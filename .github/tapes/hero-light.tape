# VHS v2 light hero demo for siso-os/bedrock-machine (100% real sandbox commands, stdlib Python only)
Output hero-light.mp4

Set Shell "bash"
Set FontSize 20
Set Width 1200
Set Height 680
Set Framerate 30
Set Padding 24
Set TypingSpeed 28ms
Set Theme "Catppuccin Latte"

Hide
Type "source .github/tapes/setup-sandbox.sh && clear"
Enter
Sleep 3s
Show

Sleep 300ms
Type "# 1. Fail-closed host pressure & 5-integer health (stdlib Python, 0 deps)"
Enter
Sleep 300ms
Type "bin/siso-disk pressure"
Enter
Sleep 2.5s

Type "bin/siso-client-health --collect --path /tmp/bm-demo"
Enter
Sleep 1.2s

Type "# 2. Dry-run L1.5 hibernation -> 24h quarantine -> instant atomic undo"
Enter
Sleep 300ms
Type "bin/siso-disk hibernate --dry-run /tmp/bm-demo/lanes/app-wt"
Enter
Sleep 1.8s

Type "bin/siso-disk quarantine /tmp/bm-demo/lanes/app-wt"
Enter
Sleep 1.5s

Hide
Type `OP=$(python3 -c "import sqlite3; c=sqlite3.connect('/tmp/bm-demo/state/siso-disk/state.sqlite'); print(c.execute('SELECT op_id FROM intents ORDER BY created_at DESC LIMIT 1').fetchone()[0])")`
Enter
Sleep 500ms
Show

Type 'bin/siso-disk undo "$OP"'
Enter
Sleep 1.5s

Type "# 3. Signed Ed25519 release receiver + zero-drift site-facts gate"
Enter
Sleep 300ms
Type "bin/siso-release-receive status --json"
Enter
Sleep 2s

Type "python3 bin/emit-site-facts.py --check"
Enter
Sleep 2.5s

Hide
Type "rm -rf /tmp/bm-demo"
Enter
Sleep 200ms
