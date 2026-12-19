# VHS tape for mcp-audit terminal demo
# Run from repo root: vhs assets/demo.tape

Output assets/demo.gif

Require mcp-audit
Require python3

Set Shell "bash"
Set FontFamily "Ubuntu Sans Mono"
Set FontSize 14
Set Width 1160
Set Height 680
Set Padding 22
Set Margin 14
Set MarginFill "#070B14"
Set BorderRadius 10
Set WindowBar Colorful
Set Framerate 20
Set TypingSpeed 40ms
Set CursorBlink false

Set Theme {
  "name": "mcp-audit-dark",
  "black": "#0F172A",
  "red": "#FB7185",
  "green": "#34D399",
  "yellow": "#FBBF24",
  "blue": "#38BDF8",
  "magenta": "#C084FC",
  "cyan": "#22D3EE",
  "white": "#E2E8F0",
  "brightBlack": "#64748B",
  "brightRed": "#FDA4AF",
  "brightGreen": "#6EE7B7",
  "brightYellow": "#FDE047",
  "brightBlue": "#7DD3FC",
  "brightMagenta": "#D8B4FE",
  "brightCyan": "#67E8F9",
  "brightWhite": "#F8FAFC",
  "background": "#090E1A",
  "foreground": "#E2E8F0",
  "selectionBackground": "#1E293B",
  "cursorColor": "#22D3EE"
}

# Set up clean prompt and environment off-camera
Hide
Type `export PATH="$PWD/.venv/bin:$PATH" FORCE_COLOR=1`
Enter
Type `export PS1="\[\e[1;36m\]❯ \[\e[0m\]"`
Enter
Type "rm -f .mcp-audit-lock.json && clear"
Enter
Sleep 400ms
Show

# 1. Scan a clean MCP server -> PASS
Sleep 400ms
Type "# 1. Scan a clean MCP server"
Enter
Sleep 300ms
Type `mcp-audit scan "python3 examples/safe_server.py"`
Enter
Sleep 2.5s

# 2. Scan & fuzz a vulnerable MCP server -> CRITICAL findings
Type "clear"
Enter
Sleep 300ms
Type "# 2. Scan & fuzz a vulnerable MCP server"
Enter
Sleep 300ms
Type `mcp-audit scan --fuzz "python3 examples/vulnerable_server.py"`
Enter
Sleep 4s

# 3. Pin server definitions and catch a post-approval rug pull
Type "clear"
Enter
Sleep 300ms
Type "# 3. Pin definitions and detect a post-approval rug pull"
Enter
Sleep 300ms
Type `mcp-audit lock "python3 examples/vulnerable_server.py"`
Enter
Sleep 1.8s
Type `mcp-audit diff "python3 examples/vulnerable_server.py --rug-pull"`
Enter
Sleep 4.5s

# Clean up temporary lockfile off-camera
Hide
Type "rm -f .mcp-audit-lock.json"
Enter
Sleep 300ms
