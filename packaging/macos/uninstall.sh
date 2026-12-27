#!/bin/sh
# Remove NusaProtect from this Mac. Run it with sudo:
#   sudo "/Library/Application Support/NusaProtect/uninstall.sh"
# Each person's own settings in their Library folder stay.
set -eu
if [ "$(id -u)" -ne 0 ]; then
  echo "Run this with sudo." >&2
  exit 1
fi
service=io.github.jahrulnr.nusaprotect.service
/usr/bin/pkill -x npgui || true
/bin/launchctl bootout "system/$service" 2>/dev/null || true
# The service puts routes and DNS back before it ends.
i=0
while /usr/bin/pgrep -x npservice >/dev/null && [ "$i" -lt 25 ]; do
  sleep 1
  i=$((i + 1))
done
rm -f "/Library/LaunchDaemons/$service.plist"
if [ "$(readlink /usr/local/bin/npclient)" = "/Library/Application Support/NusaProtect/bin/npclient" ]; then
  rm -f /usr/local/bin/npclient
fi
rm -rf /Applications/NusaProtect.app "/Library/Application Support/NusaProtect"
/usr/sbin/pkgutil --forget io.github.jahrulnr.nusaprotect >/dev/null
echo "NusaProtect was removed."
