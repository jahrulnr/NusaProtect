#!/bin/bash
# Pack NusaProtect for macOS into one installer (.pkg). Run on a Mac, after
# `make backend` and `make frontend`:
#   packaging/macos/build-pkg.sh --version 1.0.0 --output NusaProtect.pkg
#
# /Applications/NusaProtect.app holds what runs as the user. The service and
# the libraries it loads run as root, so they live in a folder that only root
# can change: /Library/Application Support/NusaProtect.
#
# Without a certificate the programs get an ad-hoc signature, which is what
# Apple silicon needs to run them at all. Set MACOS_APP_IDENTITY and
# MACOS_INSTALLER_IDENTITY to sign for distribution.
set -euo pipefail

version=
output=
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=$2; shift 2 ;;
    --output) output=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$version" ] || [ -z "$output" ]; then
  echo "version and output are required" >&2
  exit 2
fi

root=$(cd "$(dirname "$0")/../.." && pwd)
here="$root/packaging/macos"
backend="$root/router/target/release"
gui="$root/src-tauri/target/release/nusaprotect"
identity=${MACOS_APP_IDENTITY:--}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
stage="$work/root"
app="$stage/Applications/NusaProtect.app"
login="$app/Contents/Helpers/NusaProtect Login.app"
support="$stage/Library/Application Support/NusaProtect"

install -d "$app/Contents/MacOS" "$app/Contents/Resources" "$login/Contents/MacOS" "$login/Contents/Resources" \
  "$support/bin" "$support/lib/gpclient" "$support/licenses" "$stage/Library/LaunchDaemons" "$stage/usr/local/bin"

plist() { sed "s/@VERSION@/$version/g" "$here/$1" > "$2"; }
plist Info.plist "$app/Contents/Info.plist"
plist Login-Info.plist "$login/Contents/Info.plist"
install -m 755 "$gui" "$app/Contents/MacOS/npgui"
install -m 755 "$backend/gpauth" "$login/Contents/MacOS/npauth"
ln -s "NusaProtect Login.app/Contents/MacOS/npauth" "$app/Contents/Helpers/npauth"
install -m 644 "$root/src-tauri/icons/icon.icns" "$app/Contents/Resources/icon.icns"
install -m 644 "$root/src-tauri/icons/icon.icns" "$login/Contents/Resources/icon.icns"

install -m 755 "$backend/gpservice" "$support/bin/npservice"
install -m 755 "$backend/gpclient" "$support/bin/npclient"
ln -s "/Applications/NusaProtect.app/Contents/Helpers/npauth" "$support/bin/npauth"
ln -s "/Library/Application Support/NusaProtect/bin/npclient" "$stage/usr/local/bin/npclient"
install -m 755 "$here/uninstall.sh" "$support/uninstall.sh"
install -m 644 "$here/io.github.jahrulnr.nusaprotect.service.plist" "$stage/Library/LaunchDaemons/"

# Copy every library that is not part of macOS, and what those need in turn.
libraries="$support/lib/gpclient"
dependencies() { otool -L "$1" | awk 'NR > 1 { print $1 }' | grep -vE '^(/usr/lib/|/System/)' || true; }
collect() { # file, folder of the file it was copied from
  local reference name source
  for reference in $(dependencies "$1"); do
    name=$(basename "$reference")
    [ "$name" = "$(basename "$1")" ] && continue
    if [ ! -f "$libraries/$name" ]; then
      case "$reference" in
        @rpath/libopenconnect*) source=$(sh "$root/router/scripts/macos-openconnect-library.sh" "$backend/gpservice") ;;
        @rpath/* | @loader_path/*) source="$2/$name" ;;
        *) source=$reference ;;
      esac
      install -m 644 "$source" "$libraries/$name"
      # Homebrew keeps each licence beside the library it built.
      local keg
      keg=$(cd "$(dirname "$(readlink -f "$source")")/.." && pwd)
      find "$keg" -maxdepth 1 -type f \( -name 'COPYING*' -o -name 'LICENSE*' -o -name 'Copyright' \) \
        -exec install -m 644 {} "$support/licenses/$(basename "$(dirname "$keg")")-$(basename "$keg").txt" \; 2>/dev/null || true
      collect "$libraries/$name" "$(dirname "$(readlink -f "$source")")"
    fi
    install_name_tool -change "$reference" "@rpath/$name" "$1"
  done
}
collect "$support/bin/npservice" "$backend"
collect "$support/bin/npclient" "$backend"
for program in "$app/Contents/MacOS/npgui" "$login/Contents/MacOS/npauth"; do
  collect "$program" "$backend"
  install_name_tool -add_rpath "/Library/Application Support/NusaProtect/lib/gpclient" "$program"
done
for library in "$libraries"/*.dylib; do
  install_name_tool -id "@rpath/$(basename "$library")" -add_rpath @loader_path "$library"
done
for program in "$support/bin/npservice" "$support/bin/npclient"; do
  # Only the packaged folder may supply libraries to a root program.
  otool -l "$program" | awk '/LC_RPATH/ { r=1 } r && $1 == "path" { print $2; r=0 }' | while read -r path; do
    case "$path" in @executable_path/*) ;; *) install_name_tool -delete_rpath "$path" "$program" ;; esac
  done
done
install -m 644 "$root/LICENSE" "$support/licenses/NusaProtect-GPL-3.0.txt"
install -m 644 "$root/router/crates/openconnect/deps/openconnect/COPYING.LGPL" "$support/licenses/OpenConnect-LGPL-2.1.txt"

for file in "$app/Contents/MacOS/npgui" "$login/Contents/MacOS/npauth" "$support"/bin/np{service,client} "$libraries"/*.dylib; do
  if otool -L "$file" | awk 'NR > 1 { print $1 }' | grep -E '^/(opt|usr/local|Users|private)'; then
    echo "$file still needs files from this Mac" >&2
    exit 1
  fi
done

options=(--force --sign "$identity")
if [ "$identity" != - ]; then options+=(--options runtime --timestamp); fi
codesign "${options[@]}" "$libraries"/*.dylib
codesign "${options[@]}" --identifier io.github.jahrulnr.nusaprotect.service "$support/bin/npservice"
codesign "${options[@]}" --identifier io.github.jahrulnr.nusaprotect.cli "$support/bin/npclient"
codesign "${options[@]}" "$login"
codesign "${options[@]}" "$app"
codesign --verify --deep --strict "$app"

# macOS would otherwise update a copy of the app that it finds elsewhere, and
# the service would be left with a different version.
pkgbuild --analyze --root "$stage" "$work/components.plist" >/dev/null
i=0
while /usr/libexec/PlistBuddy -c "Set :$i:BundleIsRelocatable false" "$work/components.plist" 2>/dev/null; do i=$((i + 1)); done
pkgbuild --root "$stage" --component-plist "$work/components.plist" --scripts "$here/scripts" \
  --identifier io.github.jahrulnr.nusaprotect --version "$version" --ownership recommended "$work/nusaprotect.pkg"
sed -e "s/@VERSION@/$version/g" -e "s/@ARCH@/$(uname -m)/g" "$here/distribution.xml" > "$work/distribution.xml"
install -d "$work/resources"
install -m 644 "$root/LICENSE" "$work/resources/LICENSE"
sign=()
if [ -n "${MACOS_INSTALLER_IDENTITY:-}" ]; then sign=(--sign "$MACOS_INSTALLER_IDENTITY" --timestamp); fi
mkdir -p "$(dirname "$output")"
productbuild --distribution "$work/distribution.xml" --package-path "$work" --resources "$work/resources" ${sign[@]+"${sign[@]}"} "$output"
echo "$output"
