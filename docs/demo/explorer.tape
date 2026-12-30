# The full-screen explorer: query, pick fields, read a record, export. The still
# images in the README are taken along the way.
Output docs/img/explorer.gif
Set Shell bash
Set FontSize 15
Set Width 1180
Set Height 620
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WindowBar Colorful
Set BorderRadius 8

Hide
Type "source docs/demo/setup.sh" Enter
Type "clear" Enter
Show

Type "censys_go tui"
Enter
Sleep 1s
Type 'host.services.software.product="openssh"'
Sleep 600ms
Enter
Sleep 2s
Screenshot docs/img/explorer-results.png
Sleep 500ms

Type "f"
Sleep 800ms
Type "software version"
Sleep 1.2s
Tab
Sleep 800ms
Screenshot docs/img/explorer-fields.png
Sleep 500ms
Enter
Sleep 1.5s

Type "r"
Sleep 600ms
Type "country"
Sleep 800ms
Enter
Sleep 1.5s
Screenshot docs/img/explorer-report.png
Sleep 1.2s
Escape
Sleep 500ms

Down@250ms 4
Enter
Sleep 1.5s
Down@120ms 13
Sleep 400ms
Screenshot docs/img/explorer-record.png
Sleep 1.2s
Type "p"
Sleep 2.5s
Type "b"
Sleep 1.5s

Type "e"
Sleep 800ms
Tab
Right@500ms 3
Tab@300ms 2
Space
Sleep 1s
Screenshot docs/img/explorer-export.png
Sleep 800ms
Enter
Sleep 1.5s
Type "y"
Sleep 2.5s
Hide
Type "q"
Sleep 300ms
Type "rm -f censys-export.csv" Enter
