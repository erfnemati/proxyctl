#!/usr/bin/env python3
"""A stand-in for `journalctl -u UNIT --since @N -o cat`: the output the stand-in systemctl
collected from a unit, cut to the lines Xray stamped at or after N."""
import sys
import time


def main(argv):
    unit = argv[argv.index("-u") + 1]
    since = float(argv[argv.index("--since") + 1].lstrip("@")) if "--since" in argv else 0
    try:
        with open(f"/var/log/fake-systemd-{unit}.log", errors="replace") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        return 0
    for line in lines:
        try:
            stamp = time.mktime(time.strptime(line[:19], "%Y/%m/%d %H:%M:%S"))
        except ValueError:
            continue
        if stamp >= int(since):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
