#!/bin/sh
set -eu
[ "$#" -ge 3 ] || {
	echo "usage: build-pkg.sh <telara binary> <version> <output.pkg> [installer signing identity]" >&2
	exit 2
}
binary=$1
version=$2
output=$3
identity=${4:-}
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/root/usr/local/bin" "$work/root/usr/local/share/telara" "$work/root/Library/LaunchAgents" "$work/scripts"
install -m 755 "$binary" "$work/root/usr/local/bin/telara"
install -m 755 "$here/uninstall.sh" "$work/root/usr/local/share/telara/uninstall.sh"
for agent in dev.telara.cli.scan dev.telara.cli.receiver; do
	install -m 644 "$here/$agent.plist" "$work/root/Library/LaunchAgents/$agent.plist"
done
install -m 755 "$here/postinstall" "$work/scripts/postinstall"

pkgbuild --root "$work/root" --scripts "$work/scripts" --identifier dev.telara.cli --version "$version" \
	--install-location / --ownership recommended "$work/component.pkg"
if [ -n "$identity" ]; then
	productbuild --distribution "$here/Distribution.xml" --package-path "$work" --sign "$identity" "$output"
else
	productbuild --distribution "$here/Distribution.xml" --package-path "$work" "$output"
fi
