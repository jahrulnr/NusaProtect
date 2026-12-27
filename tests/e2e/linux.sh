#!/bin/bash
# Install nothing, change nothing on the host: two network namespaces play the
# work laptop and the internet. Needs root and an installed NusaProtect.
#   sudo tests/e2e/linux.sh [--gui USER FOLDER]
# With --gui it also drives the app as USER with the keyboard only, on the
# display in $DISPLAY, and leaves screenshots in FOLDER. That needs xdotool,
# ImageMagick, sudo and a window manager.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
unset http_proxy https_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY all_proxy SSL_CERT_FILE SSL_CERT_DIR # not for the namespace
client="ip netns exec np-client $work/laptop"
host=vpn.nusaprotect.test
fail() { echo "FAILED: $*" >&2; tail -n 40 "$work"/*.log >&2 || true; exit 1; }
ok() { echo "ok: $*"; }
# shellcheck disable=SC2317
cleanup() {
  for ns in np-client np-net; do
    ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
  done
  sleep 1
  ip netns del np-client 2>/dev/null || true
  ip netns del np-net 2>/dev/null || true
  rm -rf /etc/netns/np-client "$work"
}
trap cleanup EXIT

# A network namespace still shares the resolver service and the system bus of
# the host, whose name servers the namespace cannot reach. Hide both.
cat > "$work/laptop" <<'END'
#!/bin/bash
if [ -d /run/systemd/resolve ]; then
  mount -t tmpfs none /run/systemd/resolve
  touch /run/systemd/resolve/resolv.conf /run/systemd/resolve/stub-resolv.conf
  mount --bind /etc/netns/np-client/resolv.conf /run/systemd/resolve/resolv.conf
  mount --bind /etc/netns/np-client/resolv.conf /run/systemd/resolve/stub-resolv.conf
fi
mount --bind "$(dirname "$0")/trust.crt" /etc/ssl/certs/ca-certificates.crt
[ ! -d /run/dbus ] || mount -t tmpfs none /run/dbus
exec "$@"
END
chmod 755 "$work/laptop"

ip netns add np-client
ip netns add np-net
ip link add np0 netns np-client type veth peer name np1 netns np-net
ip -n np-client addr add 192.0.2.2/24 dev np0
ip -n np-net addr add 192.0.2.1/24 dev np1
ip -n np-net addr add 203.0.113.9/32 dev np1
for ns in np-client np-net; do ip -n "$ns" link set lo up; done
ip -n np-client link set np0 up
ip -n np-net link set np1 up
ip -n np-client route add default via 192.0.2.1
mkdir -p /etc/netns/np-client
echo "nameserver 192.0.2.1" > /etc/netns/np-client/resolv.conf

"$here/make-certificate.sh" "$work" "$host"
cat /etc/ssl/certs/ca-certificates.crt "$work/ca.crt" > "$work/trust.crt"
mkdir "$work/impostor"
"$here/make-certificate.sh" "$work/impostor" "$host"
serve() {
  : > "$work/server.log"
  ip netns exec np-net python3 "$here/fake_gp_server.py" --listen 192.0.2.1 --port 443 --address "$host" \
    --certificate "$work/server.pem" --public-dns 192.0.2.1 "$@" > "$work/server.log" 2>&1 &
  server=$!
  for _ in $(seq 50); do grep -q listening "$work/server.log" && return; sleep 0.1; done
  fail "no server"
}
serve

state() { ip -n np-client route; $client nft list ruleset; cat /etc/netns/np-client/resolv.conf; }
state > "$work/before"
restored() { # what has just ended
  for _ in $(seq 50); do
    state > "$work/after"
    diff "$work/before" "$work/after" > "$work/difference.log" && return
    sleep 0.2
  done
  fail "something was left behind after $1"
}
lookup() { $client dig +short +time=5 +tries=1 "$1" A | grep -v '^;' || true; }
[ -z "$(lookup intranet.corp.test)" ] || fail "the work name resolves without the VPN"

start() {
  echo "correct horse" | $client npclient "$@" connect "$host" --user tester --passwd-on-stdin --hip \
    > "$work/client.log" 2>&1 &
  for _ in $(seq 150); do
    [ -n "$(lookup intranet.corp.test 2>/dev/null)" ] && return
    kill -0 $! 2>/dev/null || fail "the client stopped"
    sleep 0.2
  done
  fail "no VPN after 30 seconds"
}
stop() {
  $client pkill -"$1" -x npclient
  for _ in $(seq 100); do $client pgrep -x npclient >/dev/null || break; sleep 0.1; done
  sleep 1
}

start
ok "signed in and connected"
[ "$(lookup intranet.corp.test)" = 10.77.1.10 ] || fail "work name"
$client ping -c1 -W3 10.77.1.10 >/dev/null || fail "work address"
ok "a work name and its address work"
[ "$(lookup outside.corp.test)" = 198.51.100.77 ] || fail "work name outside the prefixes"
$client ping -c1 -W3 198.51.100.77 >/dev/null || fail "work address outside the prefixes"
ok "a work name outside the prefixes gets its own route"
[ "$(lookup site.example)" = 203.0.113.9 ] || fail "public name"
$client ip route get 203.0.113.9 | grep -q np0 || fail "public address goes through the VPN"
$client ping -c1 -W3 203.0.113.9 >/dev/null || fail "public address"
ok "a public name and its address stay outside the VPN"
[ "$(lookup long.example)" = 203.0.113.10 ] || fail "an answer that needs TCP"
grep '"long.example"' "$work/server.log" | grep -q tcp || fail "TCP lookup never reached the resolver"
ok "answers that need TCP arrive"
grep -q '"event": "hip"' "$work/server.log" || fail "no device report"
ok "the gateway got the device report"
stop TERM
restored "disconnecting"
grep -q '"event": "logout"' "$work/server.log" || fail "no sign-out at the gateway"
ok "disconnecting restores routes, DNS and firewall"

start
stop KILL 2>/dev/null
$client pkill -KILL -x allowroute || true
$client npclient disconnect >/dev/null 2>&1 || true
start
[ "$(lookup intranet.corp.test)" = 10.77.1.10 ] || fail "work name after a crash"
stop TERM
restored "a crash"
ok "a crash is cleaned up by the next connection"

kill "$server"
serve --impostor "$work/impostor/server.pem"
echo "correct horse" | timeout 20 $client npclient connect "$host" --user tester --passwd-on-stdin > "$work/client.log" 2>&1 || true
grep -q '/ssl-vpn/login.esp' "$work/server.log" || fail "never signed in to the gateway"
if grep -q '/ssl-vpn/getconfig.esp' "$work/server.log"; then fail "gave the session to a server with another certificate"; fi
grep -q "certificate of the gateway $host could not be verified" "$work/client.log" || fail "no reason for the refusal"
ok "a gateway with an untrusted certificate never gets the session"
kill "$server"
serve

if [ "${1:-}" = --gui ]; then
  user=$2
  shots=$3
  mkdir -p "$shots" "$work/bin" "$work/home"
  # Stands in for the password dialog of the desktop, which nobody can answer here.
  printf '#!/bin/sh\nshift 2\nexec sudo -n env PKEXEC_UID=%s "$@"\n' "$(id -u "$user")" > "$work/bin/pkexec"
  chmod 755 "$work" "$work/bin" "$work/bin/pkexec"
  chown "$user" "$work/home"
  $client sudo -u "$user" env -u XDG_RUNTIME_DIR DISPLAY="$DISPLAY" HOME="$work/home" PATH="$work/bin:$PATH" \
    XDG_CURRENT_DESKTOP=GNOME dbus-run-session -- npclient launch-gui > "$work/gui.log" 2>&1 &
  for _ in $(seq 100); do window=$(xdotool search --onlyvisible --name '^NusaProtect$' | tail -1) && [ -n "$window" ] && break; sleep 0.2; done
  [ -n "${window:-}" ] || fail "no window"
  shot() { sleep 1; import -window "$window" "$shots/$1.png"; }
  xdotool windowfocus --sync "$window"
  shot app-1-start
  xdotool type --delay 20 "$host"
  xdotool key Return
  for _ in $(seq 50); do grep -q ssl-vpn/prelogin "$work/server.log" && break; sleep 0.1; done
  : > "$work/server.log"
  sleep 2
  shot app-2-sign-in
  xdotool type --delay 20 tester
  xdotool key Tab
  xdotool type --delay 20 "correct horse"
  xdotool key Return
  for _ in $(seq 100); do [ "$(lookup intranet.corp.test)" = 10.77.1.10 ] && break; sleep 0.2; done
  shot app-3-connected
  [ "$(lookup intranet.corp.test)" = 10.77.1.10 ] || fail "the app did not connect"
  ok "the app connects with the keyboard alone"
  xdotool key Tab space
  for _ in $(seq 50); do grep -q '"logout"' "$work/server.log" && break; sleep 0.2; done
  shot app-4-disconnected
  restored "disconnecting in the app"
  ok "the app disconnects and restores the network"
  # The new server knows nothing of the saved session, and wants a sign-in page.
  # It also speaks no TLS but the one that many portals settle on.
  kill "$server"
  serve --saml --tls12
  xdotool key Return
  for _ in $(seq 100); do [ "$(lookup intranet.corp.test)" = 10.77.1.10 ] && break; sleep 0.2; done
  shot app-5-company-sign-in
  [ "$(lookup intranet.corp.test)" = 10.77.1.10 ] || fail "no connection after the company sign-in page"
  grep -q '/company/done' "$work/server.log" || fail "the company page was not used"
  grep '"tunnel-up"' "$work/server.log" | grep -q 'TLSv1.2.*ECDHE-RSA-AES256-GCM-SHA384' || fail "the tunnel does not use TLS 1.2"
  ok "the app signs in on a page of the company, over TLS 1.2"
  xdotool key Tab space
  for _ in $(seq 50); do grep -q '"logout"' "$work/server.log" && break; sleep 0.2; done
  restored "disconnecting again"
fi
echo "all passed"
