# Sourced by the demo tapes inside the recording shell. Points censys_go at the
# local mock API and gives it throwaway credentials and a throwaway HOME, so a
# recording never reads or writes the real ~/.censys.
export PS1='\[\e[1;32m\]$\[\e[0m\] '
export CENSYS_ORG=demo-org CENSYS_TOKEN=demo
HOME="$(mktemp -d)"
export HOME

censys_go() { command censys_go --api-url http://127.0.0.1:8099 "$@"; }
