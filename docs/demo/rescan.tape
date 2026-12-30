# Start a live rescan and follow it to completion.
Output docs/img/rescan.gif
Set Shell bash
Set FontSize 15
Set Width 1180
Set Height 380
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WindowBar Colorful
Set BorderRadius 8

Hide
Type "source docs/demo/setup.sh" Enter
Type "clear" Enter
Show

Type "censys_go rescan 198.51.100.7:9001 --protocol unknown --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "censys_go scan-status scan-8f3a21 --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "censys_go scan-status scan-8f3a21 --format table"
Sleep 400ms
Enter
Sleep 4s
