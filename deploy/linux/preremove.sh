#!/bin/sh
set -u
case "${1:-remove}" in
remove | 0) ;;
*) exit 0 ;;
esac

accounts=$(getent passwd) || {
	echo "Could not list the users of this machine. Telara was not removed." >&2
	exit 1
}
homes=$({
	printf '%s\n' "$accounts" | awk -F: '$3 >= 1000 || $3 == 0 { print $6 }'
	ls -d /home/* 2>/dev/null
} | sort -u)

failed=""
while IFS= read -r home; do
	[ -d "$home/.telara" ] || continue
	if owner=$(stat -c %U "$home") && runuser -u "$owner" -- env HOME="$home" /usr/bin/telara device uninstall </dev/null; then
		continue
	fi
	failed="$failed $home"
done <<HOMES
$homes
HOMES

if [ -n "$failed" ]; then
	echo "Could not restore the files under:$failed. Telara was not removed." >&2
	exit 1
fi
systemctl --global disable dev.telara.cli.scan.timer dev.telara.cli.scan.path \
	dev.telara.cli.receiver.service dev.telara.cli.receiver.path
