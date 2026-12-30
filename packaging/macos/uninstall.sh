#!/bin/sh
# Remove proxyctl from macOS:
#
#     sudo /usr/local/lib/proxyctl/uninstall.sh                   everything
#     sudo /usr/local/lib/proxyctl/uninstall.sh --keep-settings   leave settings and connections
#
# It first turns the tools and guard off, which puts the system proxy, pf and DNS back as they
# were, and stops the jobs.
set -eu

keep=no
case "${1:-}" in
    "") ;;
    --keep-settings) keep=yes ;;
    *) echo "usage: uninstall.sh [--keep-settings]" >&2; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || { echo "uninstall: run it with sudo" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo "uninstall: this is for macOS" >&2; exit 1; }

user=$(/usr/local/bin/proxyctl config show 2>/dev/null | sed -n 's/^user = "\(.*\)"$/\1/p') || true
/usr/local/bin/proxyctl package-hook remove || true
# The record holds what to put back, so stop while there is still something in it.
if grep -q '": {' /var/lib/proxyctl/tools.json 2>/dev/null; then
    echo "uninstall: some settings were not put back (see above), so nothing was deleted." >&2
    echo "Try: sudo proxyctl tools off, then run this again." >&2
    exit 1
fi
# Guard is off already; this is for when proxyctl itself does not run any more.
if ! /usr/local/lib/proxyctl/guard-off.sh >/dev/null; then
    echo "uninstall: guard could not be turned off (see above), so nothing was deleted." >&2
    exit 1
fi

# The jobs are stopped already; this is for one that proxyctl could not stop.
for job in proxyctl.update proxyctl.core proxyctl.logs; do
    launchctl bootout "system/$job" 2>/dev/null || true
    rm -f "/Library/LaunchDaemons/$job.plist"
done
rm -rf /var/run/proxyctl /var/log/proxyctl
if [ "$keep" = no ]; then
    rm -rf /var/lib/proxyctl /etc/proxyctl
    if id _proxyctl_dns >/dev/null 2>&1; then
        dscl . -delete /Users/_proxyctl_dns || true
        dscl . -delete /Groups/_proxyctl_dns || true
    fi
    if [ "${user:-_proxyctl}" = _proxyctl ] && id _proxyctl >/dev/null 2>&1; then
        dscl . -delete /Users/_proxyctl || echo "uninstall: the user _proxyctl is still there" >&2
        dscl . -delete /Groups/_proxyctl || true
    fi
fi
rm -f /usr/local/bin/proxyctl /usr/local/share/zsh/site-functions/_proxyctl
rm -f /usr/local/share/man/man8/proxyctl.8 /usr/local/share/man/man8/proxyctl-*.8
rm -rf /usr/local/lib/proxyctl
if [ "$keep" = yes ]; then
    echo "proxyctl is removed; your settings are still in /etc/proxyctl and /var/lib/proxyctl"
else
    echo "proxyctl is removed"
fi
