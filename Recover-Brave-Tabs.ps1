# ==============================================================================
# Brave / Chromium Session & Tabs Recovery Script
# Extracts open windows from a Session_ file and closed windows/tabs from a
# Tabs_ file, then outputs them as clean, grouped URL lists.
# ==============================================================================

# Allow passing filenames via command-line parameters, or default to empty so
# the script prompts the user interactively below.
param(
    [string]$SessionFile,
    [string]$TabsFile,
    [string]$OutputFile = "FormattedWindows.txt"
)

# Prompt the user for filenames if they weren't provided as arguments
if (-not $SessionFile) {
    $SessionFile = Read-Host "Enter the Session_ filename (e.g., Session_13441081281875154)"
}
if (-not $TabsFile) {
    $TabsFile = Read-Host "Enter the Tabs_ filename (e.g., Tabs_1344108...)"
}

# Remove accidental single or double quotes in case the user pasted a quoted path
$SessionFile = $SessionFile.Trim('"').Trim("'")
$TabsFile    = $TabsFile.Trim('"').Trim("'")

# Verify both input files exist before launching Python
if (-not (Test-Path $SessionFile)) {
    Write-Error "Session file not found: $SessionFile"
    exit 1
}
if (-not (Test-Path $TabsFile)) {
    Write-Error "Tabs file not found: $TabsFile"
    exit 1
}

# Store the embedded Python parser in a single-quoted here-string (@' ... '@)
# so PowerShell passes all quotes, regexes, and backslashes verbatim.
$py = @'
import sys, types, struct, re, collections, io, contextlib

# Read the three arguments passed from PowerShell
SESSION_FILE = sys.argv[1]
TABS_FILE    = sys.argv[2]
OUTPUT_FILE  = sys.argv[3]

# Create a dummy 'zstd' module in memory so ccl_chromium_reader doesn't fail
# on import (SNSS session files don't use Zstandard compression).
sys.modules['zstd'] = types.ModuleType('zstd')
from ccl_chromium_reader import ccl_chromium_snss2 as snss


def parse_session(fname):
    """
    Parses a Chromium 'Session_' file (which stores currently open windows/tabs).
    SNSS packet layout in Session_ files:
      - cmd 0 (CommandSetTabWindow):        [2B size][1B cmd][4B win_id][4B tab_id]
      - cmd 2 (CommandSetTabIndexInWindow): [2B size][1B cmd][4B tab_id][4B tab_pos]
      - cmd 6 (CommandUpdateTabNavigation): [2B size][1B cmd][4B pickle_len][4B tab_id]...
    """
    with open(fname, 'rb') as f:
        raw = f.read()

    # Capture snss.main() text output in memory to get decoded URLs and byte offsets
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        snss.main([fname])

    tab_to_win = {}                          # Maps tab_id -> internal window_id
    tab_pos = {}                             # Maps tab_id -> left-to-right tab bar index
    tab_navs = collections.defaultdict(dict) # Maps tab_id -> {nav_index: url}

    for line in buf.getvalue().splitlines():
        m_off = re.search(r'offset=(\d+)', line)
        if not m_off:
            continue
        off = int(m_off.group(1))
        cmd_id = raw[off + 2]  # Byte 0-1 = record size; Byte 2 = SNSS command ID

        if cmd_id == 0:
            # Link a tab to its parent window
            win_id, tab_id = struct.unpack_from('<ii', raw, off + 3)
            tab_to_win[tab_id] = win_id

        elif cmd_id == 2:
            # Record the tab's horizontal position in the tab bar
            tab_id, idx = struct.unpack_from('<ii', raw, off + 3)
            tab_pos[tab_id] = idx

        elif cmd_id == 6:
            # Extract navigation history index and URL; read tab_id after the 4B pickle header
            m_idx = re.search(r'index=(\d+)', line)
            m_url = re.search(r"url=(['\"])(.*?)\1,", line)
            if m_idx and m_url:
                tab_id = struct.unpack_from('<i', raw, off + 7)[0]
                tab_navs[tab_id][int(m_idx.group(1))] = m_url.group(2)

    # Keep only the latest navigation URL for each tab and group by window_id
    windows = collections.defaultdict(list)
    for tab_id, navs in tab_navs.items():
        url = navs[max(navs.keys())]
        win_id = tab_to_win.get(tab_id, 0)
        pos = tab_pos.get(tab_id, tab_id)
        windows[win_id].append((pos, url))

    return windows


def parse_tabs(fname):
    """
    Parses a Chromium 'Tabs_' file (which stores recently closed windows/tabs).
    SNSS packet layout in Tabs_ files:
      - cmd 9 (CommandWindow):                  [2B size][1B cmd][4B pickle_len][4B win_id][4B sel_idx][4B num_tabs]
      - cmd 4 (CommandSelectedNavigationInTab): [2B size][1B cmd][4B tab_id][4B sel_nav_idx]
      - cmd 1 (CommandUpdateTabNavigation):     [2B size][1B cmd][4B pickle_len][4B tab_id]...
    """
    with open(fname, 'rb') as f:
        raw = f.read()

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        snss.main([fname])

    tab_sel_idx = {}                         # Maps tab_id -> active navigation index at close time
    tab_navs = collections.defaultdict(dict) # Maps tab_id -> {nav_index: url}
    events = []                              # Chronological stream of ('win', win_id, num_tabs) and ('tab', tab_id, 0)

    # Pass 1: Gather all window headers, tab headers, and navigation URLs
    for line in buf.getvalue().splitlines():
        m_off = re.search(r'offset=(\d+)', line)
        if not m_off:
            continue
        off = int(m_off.group(1))
        cmd_id = raw[off + 2]

        if cmd_id == 9:
            # Closed window header: specifies how many subsequent tab records belong to this window
            win_id, _, num_tabs = struct.unpack_from('<iii', raw, off + 7)
            events.append(('win', win_id, num_tabs))

        elif cmd_id == 4:
            # Tab header: records the tab ID and which back/forward entry was active
            tab_id, sel_idx = struct.unpack_from('<ii', raw, off + 3)
            tab_sel_idx[tab_id] = sel_idx
            events.append(('tab', tab_id, 0))

        elif cmd_id == 1:
            # Navigation entry for a tab inside the Tabs_ file
            m_idx = re.search(r'index=(\d+)', line)
            m_url = re.search(r"url=(['\"])(.*?)\1,", line)
            if m_idx and m_url:
                tab_id = struct.unpack_from('<i', raw, off + 7)[0]
                tab_navs[tab_id][int(m_idx.group(1))] = m_url.group(2)

    # Helper to pick the active (or latest) URL for a given tab_id
    def get_tab_url(tid):
        navs = tab_navs.get(tid, {})
        if not navs:
            return None
        sel = tab_sel_idx.get(tid)
        if sel in navs:
            return navs[sel]
        return navs[max(navs.keys())]

    # Pass 2: Pair each closed window header ('win') with the next 'num_tabs' tab records;
    # any tab record not claimed by a window goes into 'single_tabs'.
    closed_windows = []
    single_tabs = []
    i = 0
    while i < len(events):
        etype, eid, count = events[i]
        if etype == 'win':
            win_urls = []
            j = i + 1
            while j < len(events) and len(win_urls) < count:
                if events[j][0] == 'tab':
                    u = get_tab_url(events[j][1])
                    if u:
                        win_urls.append(u)
                j += 1
            closed_windows.append((eid, win_urls))
            i = j  # Advance past all tabs belonging to this closed window
        else:
            u = get_tab_url(eid)
            if u:
                single_tabs.append(u)
            i += 1

    return closed_windows, single_tabs


# Run both parsers
session_wins = parse_session(SESSION_FILE)
closed_wins, single_tabs = parse_tabs(TABS_FILE)

# Write all recovered windows and tabs to the output file in UTF-8
with open(OUTPUT_FILE, 'w', encoding='utf-8') as out:
    win_counter = 1

    # Section 1: Windows that were still open at the time of the Session_ snapshot
    for win_id, tabs in sorted(session_wins.items()):
        out.write(f'Window ID {win_counter} (open_win_id={win_id}):\n')
        for _, u in sorted(tabs):  # Sort tabs left-to-right by tab bar position
            out.write(f'-{u}\n')
        out.write('\n')
        win_counter += 1

    # Section 2: Whole windows that had been closed and stored in the Tabs_ file
    if closed_wins:
        out.write('=== CLOSED WINDOWS FROM TABS FILE ===\n\n')
        for win_id, urls in closed_wins:
            out.write(f'Window ID {win_counter} (closed_win_id={win_id}, {len(urls)} tabs):\n')
            for u in urls:
                out.write(f'-{u}\n')
            out.write('\n')
            win_counter += 1

    # Section 3: Individual tabs closed outside of a full-window close
    if single_tabs:
        out.write(f'Window ID {win_counter} (Standalone Closed Tabs, {len(single_tabs)} tabs):\n')
        for u in single_tabs:
            out.write(f'-{u}\n')
        out.write('\n')

print(f'Done! Session windows: {len(session_wins)} | Closed windows: {len(closed_wins)} | Standalone closed tabs: {len(single_tabs)}')
print(f'Saved to: {OUTPUT_FILE}')
'@

# Force Python to output UTF-8 so Polish/special characters in URLs don't crash Windows cp1252
$env:PYTHONUTF8 = "1"

# Pipe the Python script via stdin ('-') and pass the filenames as arguments
$py | python - $SessionFile $TabsFile $OutputFile