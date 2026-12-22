#!/bin/sh
set -u
if [ "$(id -u)" -ne 0 ]; then
	echo "Run this as root." >&2
	exit 1
fi
bin=/usr/local/bin/telara

accounts=$(dscl . -list /Users NFSHomeDirectory) || {
	echo "Could not list the users of this Mac. Nothing was removed." >&2
	exit 1
}
homes=$({
	printf '%s\n' "$accounts" | awk '{ $1 = ""; sub(/^ /, ""); print }'
	ls -d /Users/* 2>/dev/null
} | sort -u)

failed=""
while IFS= read -r home; do
	[ -d "$home/.telara" ] || continue
	if owner=$(stat -f %Su "$home") && sudo -u "$owner" env HOME="$home" "$bin" device uninstall </dev/null; then
		continue
	fi
	failed="$failed $home"
done <<HOMES
$homes
HOMES

if [ -n "$failed" ]; then
	echo "Could not restore the files under:$failed. Nothing was removed." >&2
	exit 1
fi

for user in $(who | awk '$2 == "console" { print $1 }' | sort -u); do
	uid=$(id -u "$user") || continue
	for agent in dev.telara.cli.scan dev.telara.cli.receiver; do
		launchctl bootout "gui/$uid/$agent" 2>/dev/null || true
	done
done
rm -f /Library/LaunchAgents/dev.telara.cli.scan.plist /Library/LaunchAgents/dev.telara.cli.receiver.plist "$bin"
rm -f "/Library/Application Support/Telara/enrollment.key"
rm -rf /usr/local/share/telara
pkgutil --forget dev.telara.cli >/dev/null 2>&1 || true
echo "Telara was removed."
