# Search, aggregate, then pivot from a certificate to the rest of the fleet.
Output docs/img/hunt.gif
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

Type "censys_go search -q 'host.services.port=9001' --quiet | jq -r '[.ip, .asn, .country] | @tsv'"
Sleep 400ms
Enter
Sleep 2s

Type "censys_go aggregate -q 'host.services.port=9001' --field host.location.country --format table"
Sleep 400ms
Enter
Sleep 2.5s

Type "clear" Enter
Type "censys_go cert-hosts 3fa1b2c4d5e60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f90 --format table"
Sleep 400ms
Enter
Sleep 4s
