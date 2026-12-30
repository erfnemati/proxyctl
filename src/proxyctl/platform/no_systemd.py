"""What macOS and Windows do without systemd: an update job that runs every hour and looks whether
it is time, and logs that are files."""
import os
import re
import time

from proxyctl.files import write_atomic

# How long after a good run the next one is due; a bit less than the interval, so that the hourly
# job does not slip by an hour each time.
DUE = {"hourly": 1800, "daily": 23 * 3600, "weekly": 7 * 24 * 3600 - 3600}
_STAMP = re.compile(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)(\.\d+)? ")


class HourlyUpdates:
    @property
    def _stamp(self):
        return os.path.join(self.paths.lib, "update-last")

    def update_due(self, interval):
        try:
            age = time.time() - os.stat(self._stamp).st_mtime
        except OSError:
            return True
        return not 0 <= age < DUE[interval]

    def update_done(self):
        write_atomic(self._stamp, "the last automatic update that went well\n")


def log_since(path, since):
    """The lines of the core's log since a time, or None when it cannot be read."""
    try:
        with open(path, "rb") as f:
            f.seek(max(0, os.fstat(f.fileno()).st_size - 4_000_000))
            text = f.read().decode("utf-8", "replace")
    except OSError:
        return None
    lines, keep = [], False
    for line in text.splitlines():
        m = _STAMP.match(line)
        if m:      # local time; a line without a time belongs to the one before it
            t = time.mktime(time.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"))
            keep = t + float(m.group(2) or 0) >= since
        if keep:
            lines.append(line)
    return "\n".join(lines)
