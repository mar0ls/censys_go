# Collections, tags and comments: keep what you learn on the asset.
Output docs/img/team.gif
Set Shell bash
Set FontSize 15
Set Width 1180
Set Height 680
Set Padding 18
Set Theme "Catppuccin Mocha"
Set TypingSpeed 35ms
Set WindowBar Colorful
Set BorderRadius 8

Hide
Type "source docs/demo/setup.sh" Enter
Type "clear" Enter
Show

Type "censys_go collections list --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "censys_go collections events col-7a1 --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "clear" Enter
Type "censys_go tags assign tag-3f2 198.51.100.7 --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "censys_go comments add 198.51.100.7 C2 panel, matches IR-42 --format table"
Sleep 400ms
Enter
Sleep 4s
