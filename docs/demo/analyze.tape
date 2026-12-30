# Turn a legacy query into CenQL, diff a host over time, then pivot with CensEye.
Output docs/img/analyze.gif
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

Type "censys_go convert-query 'services.port: 9001' 'ipv4_host_count > 10' --format table"
Sleep 400ms
Enter
Sleep 3s

Type "clear" Enter
Type "censys_go host-diff 198.51.100.7 --since 2026-03-01 --until 2026-05-19 --format table"
Sleep 400ms
Enter
Sleep 3s

Type "clear" Enter
Type "censys_go censeye run 198.51.100.7 --interval 500ms --format table"
Sleep 400ms
Enter
Sleep 5s
