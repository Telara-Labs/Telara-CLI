#!/bin/sh
set -eu
if ! command -v systemctl >/dev/null 2>&1; then
	echo "systemd was not found, so no scan or receiver was scheduled." >&2
	exit 1
fi
systemctl --global enable dev.telara.cli.scan.timer dev.telara.cli.scan.path \
	dev.telara.cli.receiver.service dev.telara.cli.receiver.path
if [ -f /etc/telara/enrollment.key ]; then
	chmod 644 /etc/telara/enrollment.key
fi
