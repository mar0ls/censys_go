# The commands added with SDK v0.27: enrich, dns, service-history.
Output docs/img/enrich-dns.gif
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

Type "censys_go enrich 198.51.100.7 --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "clear" Enter
Type "censys_go dns example.test --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "censys_go dns 198.51.100.7 --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "clear" Enter
Type "censys_go service-history 198.51.100.7 --port 9001 --format table"
Sleep 400ms
Enter
Sleep 4s
