# Finding names under a domain, what an address exposes, and field names.
Output docs/img/discover.gif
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

Type "censys_go subdomains example.test --format table"
Sleep 400ms
Enter
Sleep 3s

Type "censys_go hnri 203.0.113.77 --format table"
Sleep 400ms
Enter
Sleep 3s

Type "clear" Enter
Type "censys_go fields software version | head -4"
Sleep 400ms
Enter
Sleep 2s

Type "censys_go search 'host.services.software.product=openssh' --quiet --format csv --fields host.ip,host.services.software.version | head -6"
Sleep 400ms
Enter
Sleep 4s
