#!/bin/bash
# Installs NusaProtect, connects to a fake gateway on this Mac and removes it
# again. It changes the machine, so run it only on a disposable one.
#   tests/e2e/macos.sh PACKAGE SCREENSHOTS
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
package=$1
shots=$2
work=$(mktemp -d)
host=vpn.nusaprotect.test
support="/Library/Application Support/NusaProtect"
service=system/io.github.jahrulnr.nusaprotect.service
mkdir -p "$shots"
[ ! -e /Applications/NusaProtect.app ] || { echo "NusaProtect is already installed here." >&2; exit 1; }

ok() { echo "ok: $*"; }
fail() {
  echo "FAILED: $*" >&2
  screencapture -x "$shots/failure.png" || true
  for log in "$work"/*.log; do echo "==> $log"; tail -n 60 "$log"; done >&2
  sudo launchctl print "$service" 2>&1 | head -n 40 >&2 || true
  log show --last 5m --style compact --info --predicate 'subsystem == "io.github.jahrulnr.nusaprotect"' 2>/dev/null | tail -n 80 >&2 || true
  state >&2
  exit 1
}
trap 'fail "line $LINENO"' ERR

# What the VPN could leave behind. ARP and neighbour entries come and go by
# themselves, and reach_gateway below changes how this Mac reaches itself.
state() {
  netstat -rnf inet | awk 'NR > 4 && $3 !~ /L/ { print $1, $2, $3, $4 }' | grep -vE "^(224|255|$address)" | sort
  scutil --dns | awk '/^DNS configuration \(for scoped/ { exit } /nameserver|domain|port/ { print $1, $2, $3 }' | sort -u
  ls /etc/resolver 2>/dev/null || true
}
until_true() { # seconds, description, command
  local end=$((SECONDS + $1)) what=$2
  shift 2
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || fail "not in time: $what"
    sleep 0.5
  done
}
# The system's own lookup, which is what apps use.
lookup() { dscacheutil -flushcache; dscacheutil -q host -a name "$1" | awk '/^ip_address/ { print $2; exit }'; }
resolves() { [ "$(lookup "$1")" = "$2" ]; }
clean() { state > "$work/after"; diff "$work/before" "$work/after" > "$work/difference.log"; }

address=$(ipconfig getifaddr "$(route -n get default | awk '/interface:/ { print $2 }')")
echo "$address $host" | sudo tee -a /etc/hosts > /dev/null
"$here/make-certificate.sh" "$work" "$host"
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$work/ca.crt"
serve() {
  : > "$work/server.log"
  python3 "$here/fake_gp_server.py" --listen "$address" --port 8443 --address "$host:8443" \
    --certificate "$work/server.pem" --hip-file "$work/hip.xml" "$@" > "$work/server.log" 2>&1 &
  server=$!
  until_true 60 "the test gateway" grep -q listening "$work/server.log"
}
trap 'kill "$server" 2>/dev/null || true' EXIT
serve
state > "$work/before"

sudo installer -pkg "$package" -target / > "$work/installer.log"
service_runs() { sudo launchctl print "$service" 2>/dev/null | grep -q 'state = running'; }
until_true 20 "the service runs" service_runs
[ "$(stat -f '%Su:%Sg %Lp' "$support/bin/npservice")" = "root:wheel 755" ] || fail "the service program is not protected"
[ -z "$(find "$support" /Applications/NusaProtect.app ! -type l \( -perm -0002 -o ! -user root \))" ] || fail "others can change program files"
/Applications/NusaProtect.app/Contents/Helpers/npauth --version
npclient --version
ok "installed, and the service runs from a protected folder"

# The gateway is this same Mac. The client sends its packets to the router, as
# it must for a real gateway, and not every router sends them back.
has_gateway_route() { netstat -rnf inet | awk -v address="$address" '$1 == address && $3 ~ /G/ { found = 1 } END { exit !found }'; }
reach_gateway() {
  until_true 40 "the tunnel is up" has_gateway_route
  sudo route -n delete -host "$address" > /dev/null
}

tunnel_works() {
  reach_gateway
  until_true 40 "the work name resolves" resolves intranet.corp.test 10.77.1.10
  ping -c 2 -t 5 10.77.1.10 > /dev/null || fail "the work address does not answer"
  ok "a work name and its address work"
  resolves outside.corp.test 198.51.100.77 || fail "work name outside the prefixes"
  ping -c 2 -t 5 198.51.100.77 > /dev/null || fail "the work address outside the prefixes does not answer"
  ok "a work name outside the prefixes gets its own route"
  public=$(lookup github.com)
  [ -n "$public" ] || fail "a public name does not resolve"
  if route -n get "$public" | grep -q 'interface: utun'; then fail "public traffic goes through the VPN"; fi
  curl -fsS -o /dev/null --max-time 30 https://github.com || fail "the internet is out of reach"
  ok "a public name and its address stay outside the VPN"
}

# Command line: one process does everything.
connect() {
  echo "correct horse" | sudo npclient connect "$host:8443" --user tester --passwd-on-stdin --hip > "$work/cli.log" 2>&1 &
}
connect
tunnel_works
[ -s "$work/hip.xml" ] || fail "no device report"
ok "the command line connects"
sudo pkill -TERM -x npclient
until_true 20 "the network is as before" clean
ok "disconnecting restores routes and DNS"
connect
reach_gateway
until_true 40 "the work name resolves again" resolves intranet.corp.test 10.77.1.10
sudo pkill -KILL -x npclient
sleep 1
sudo launchctl kickstart -k "$service"
until_true 20 "the network is as before a killed command line" clean
ok "the service cleans up after a killed command line"

# The app, with the keyboard only.
press() { osascript -e "tell application \"System Events\" to $1" > /dev/null; }
shot() { sleep 1; screencapture -x "$shots/$1.png"; }
: > "$work/server.log"
open -a /Applications/NusaProtect.app
until_true 20 "the app starts" pgrep -xq npgui
sleep 4
shot app-1-start
if press 'keystroke "x"' 2> "$work/keys.log"; then
  press 'key code 51' # delete that x
  press "keystroke \"$host:8443\""
  press 'key code 36'
  until_true 20 "the app asks to sign in" grep -q global-protect/prelogin "$work/server.log"
  sleep 2
  shot app-2-sign-in
  press 'keystroke "tester"'
  press 'key code 48'
  press 'keystroke "correct horse"'
  press 'key code 36'
  tunnel_works
  shot app-3-connected
  ok "the app connects through the service"
  # A crash of the service: launchd restarts it, and it puts the network back.
  sudo pkill -KILL -x npservice
  until_true 30 "the network is as before a crash of the service" clean
  until_true 20 "the service runs again" service_runs
  shot app-4-after-crash
  ok "a crash of the service restores routes and DNS"
  # The new server knows nothing of the saved session, and wants a sign-in page.
  # It also speaks no TLS but the one that many portals settle on.
  kill "$server"
  serve --saml --tls12
  sleep 3
  press 'key code 36'
  until_true 40 "the company page was used" grep -q /company/done "$work/server.log"
  tunnel_works
  shot app-5-company-sign-in
  ok "the app signs in on a page of the company"
else
  echo "This Mac does not let scripts press keys, so the app was only started:"
  cat "$work/keys.log"
fi

sudo "$support/uninstall.sh"
[ ! -e /Applications/NusaProtect.app ] && [ ! -e "$support" ] && [ ! -e /usr/local/bin/npclient ] || fail "files stay behind"
if service_runs; then fail "the service still runs"; fi
until_true 20 "the network is as before removing" clean
ok "removed without a trace in the network settings"
echo "all passed"
