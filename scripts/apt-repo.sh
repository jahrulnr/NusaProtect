#!/bin/sh
# Add one .deb to an apt repository directory and sign dists/<suite>.
# Usage: scripts/apt-repo.sh --deb FILE --repo DIR --key FINGERPRINT [--suite stable|jammy]
#
# stable scans pool/ (the historical layout). jammy scans pool-jammy/ so the
# Ubuntu 22.04 build can share the package name and version with the latest
# build without landing in the same Packages file.
set -eu

deb=
repo=
key=
suite=stable

while [ $# -gt 0 ]; do
  case "$1" in
    --deb) deb=$2; shift 2 ;;
    --repo) repo=$2; shift 2 ;;
    --key) key=$2; shift 2 ;;
    --suite) suite=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ -z "$deb" ] || [ -z "$repo" ] || [ -z "$key" ]; then
  echo "deb, repository directory, and signing key are required" >&2
  exit 2
fi

case "$suite" in
  stable) pool=pool ;;
  jammy) pool=pool-jammy ;;
  *) echo "unknown suite: $suite" >&2; exit 2 ;;
esac

root=$(CDPATH= cd "$(dirname "$0")/.." && pwd)
name=$(basename "$deb")
install -d "$repo/$pool/main/n/nusaprotect"
install -m 644 "$deb" "$repo/$pool/main/n/nusaprotect/$name"
install -m 644 "$root/packaging/apt/nusaprotect.gpg" "$repo/nusaprotect.gpg"

# Every architecture that apt may ask for gets its list, even an empty one, and
# every version stays in it, so that an older one can be installed again.
architectures="amd64 arm64"
(
  cd "$repo"
  for arch in $architectures; do
    list="dists/$suite/main/binary-$arch"
    install -d "$list"
    dpkg-scanpackages --multiversion --arch "$arch" "$pool" /dev/null > "$list/Packages"
    gzip -9n -c "$list/Packages" > "$list/Packages.gz"
  done
)

release="$repo/dists/$suite/Release"
{
  echo "Origin: NusaProtect"
  echo "Label: NusaProtect"
  echo "Suite: $suite"
  echo "Codename: $suite"
  echo "Architectures: $architectures"
  echo "Components: main"
  echo "Date: $(date -Ru)"
  echo "SHA256:"
  for file in $(cd "$repo/dists/$suite" && ls main/binary-*/Packages*); do
    hash=$(sha256sum "$repo/dists/$suite/$file" | awk '{print $1}')
    size=$(wc -c < "$repo/dists/$suite/$file")
    printf ' %s %8d %s\n' "$hash" "$size" "$file"
  done
} > "$release"

gpg --batch --yes --local-user "$key" --detach-sign --armor -o "$repo/dists/$suite/Release.gpg" "$release"
gpg --batch --yes --local-user "$key" --clearsign -o "$repo/dists/$suite/InRelease" "$release"
echo "$repo"
