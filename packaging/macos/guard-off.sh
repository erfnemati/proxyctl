#!/bin/sh
# Give the network back without proxyctl and without Python:
#
#     sudo /usr/local/lib/proxyctl/guard-off.sh
#
# It removes guard's own pf rules, stops guard's jobs, puts the DNS setting back and keeps guard
# off after a restart. It touches nothing that proxyctl did not add, and does no harm when guard
# is off. The trial's timer runs it too when `proxyctl guard revert` fails.
[ "$(id -u)" = 0 ] || { echo "guard-off: run it with sudo" >&2; exit 1; }
[ "$(uname -s)" = Darwin ] || { echo "guard-off: this is for macOS" >&2; exit 1; }

run=/var/run/proxyctl
lib=/var/lib/proxyctl/guard
anchor=com.apple/proxyctl

# pf forgets the anchor when rules are flushed and no table is left, hence the second time.
for what in rules Tables rules; do
    pfctl -q -a $anchor -F $what 2>/dev/null
done
if [ -f $run/guard-pf-token ]; then
    pfctl -q -X "$(cat $run/guard-pf-token)" 2>/dev/null
fi

# The DNS job puts the DNS setting back when it ends; the file is for when it could not.
for job in proxyctl.guard-refresh proxyctl.dns proxyctl.guard; do
    launchctl bootout "system/$job" 2>/dev/null
done
n=0
while launchctl print system/proxyctl.dns >/dev/null 2>&1 && [ $n -lt 15 ]; do
    sleep 1
    n=$((n + 1))
done
if [ -f $run/guard-dns.scutil ]; then
    scutil < $run/guard-dns.scutil >/dev/null
fi
rm -f /Library/LaunchDaemons/proxyctl.guard.plist $lib/proxyctl.dns.plist \
    $lib/proxyctl.guard-refresh.plist $run/guard-*
if [ -d $lib ]; then echo off > $lib/mode; fi
dscacheutil -flushcache
killall -HUP mDNSResponder 2>/dev/null
if [ -n "$(pfctl -q -a $anchor -s rules 2>/dev/null)" ]; then
    echo "guard-off: the pf rules are still there; restart the Mac" >&2
    exit 1
fi
echo "guard is off, also after a restart"
# Last, because it may be what runs this.
launchctl bootout system/proxyctl.guard-revert 2>/dev/null
exit 0
