#!/bin/sh
# Try the packages of a release the way people get them: add them to a copy of
# the apt repository, signed with a throwaway key, upgrade the version that is
# published now, and go back to it. Run as root on Ubuntu 24.04.
# Usage: tests/e2e/apt.sh VERSION DIRECTORY_WITH_DEBS REPOSITORY_COPY
set -eu

version=$1
debs=$2
repo=$(CDPATH= cd "$3" && pwd)
root=$(CDPATH= cd "$(dirname "$0")/../.." && pwd)
arch=$(dpkg --print-architecture)

work=$(mktemp -d)
source=/etc/apt/sources.list.d/nusaprotect-test.list
trap 'rm -rf "$work" "$source"' EXIT
# apt reads the repository as its own user.
chmod 755 "$work"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"

apt_get() { DEBIAN_FRONTEND=noninteractive apt-get -q "$@"; }
refresh() { apt_get update -o Dir::Etc::sourcelist="$source" -o Dir::Etc::sourceparts=- -o APT::Get::List-Cleanup=0 --error-on=any; }
installed() { dpkg-query -W -f '${Version}' nusaprotect; }
expect() {
  if [ "$2" != "$3" ]; then echo "$1: expected $3, got $2" >&2; exit 1; fi
  echo "ok: $1 ($2)"
}

before=$(sed -n 's/^Version: //p' "$repo/dists/stable/main/binary-$arch/Packages" 2>/dev/null | sort -V | tail -n 1)

gpg --batch --quiet --passphrase '' --quick-generate-key 'NusaProtect test' rsa3072 sign 1d
key=$(gpg --batch --list-keys --with-colons | sed -n 's/^fpr:*\([^:]*\):$/\1/p' | head -n 1)
gpg --batch --export "$key" > "$work/key.gpg"

for each in amd64 arm64; do
  "$root/scripts/apt-repo.sh" --deb "$debs/nusaprotect_${version}_${each}.deb" --suite stable --repo "$repo" --key "$key"
  "$root/scripts/apt-repo.sh" --deb "$debs/nusaprotect_${version}_ubuntu22_${each}.deb" --suite jammy --repo "$repo" --key "$key"
done
for list in "$repo"/dists/*/main/binary-*/Packages; do
  expect "newest version in ${list#"$repo/dists/"}" "$(sed -n 's/^Version: //p' "$list" | sort -V | tail -n 1)" "$version"
done

echo "deb [signed-by=$work/key.gpg] file:$repo stable main" > "$source"
refresh
if [ -n "$before" ] && [ "$before" != "$version" ]; then
  apt_get install -y --no-install-recommends "nusaprotect=$before"
  expect "published version" "$(installed)" "$before"
fi
apt_get install -y --no-install-recommends nusaprotect
expect "new version" "$(installed)" "$version"
npclient --version
if [ -n "$before" ] && [ "$before" != "$version" ]; then
  apt_get install -y --no-install-recommends --allow-downgrades "nusaprotect=$before"
  expect "back to the published version" "$(installed)" "$before"
fi
apt_get purge -y nusaprotect
echo "ALL PASSED"
