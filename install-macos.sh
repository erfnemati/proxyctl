#!/bin/sh
# Install or upgrade proxyctl on macOS, from a copy of the repository:
#
#     sudo ./install-macos.sh
#
# Needs Python 3.11 or newer (Apple's own python3 is older). PYTHON=/path/to/python3 chooses one:
#     sudo PYTHON=/path/to/python3 ./install-macos.sh
#
# Installs the code in /usr/local/lib/proxyctl, the command /usr/local/bin/proxyctl, the man pages
# and zsh completion. Settings are kept on an upgrade. It turns nothing on.
# Remove it with: sudo /usr/local/lib/proxyctl/uninstall.sh
set -eu
umask 022

fail() {
    echo "install-macos: $*" >&2
    exit 1
}

[ "$(uname -s)" = Darwin ] || fail "this is for macOS; on Debian use the .deb (docs/install.md)"
[ "$(id -u)" = 0 ] || fail "run it with sudo"
src=$(cd "$(dirname "$0")" && pwd)
[ -f "$src/src/proxyctl/__init__.py" ] || fail "run it from a copy of the repository"

new_enough() {
    "$1" -I -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null
}

# Homebrew's (Apple silicon, then Intel) and python.org's; of each the newest.
find_python() {
    for d in /opt/homebrew/bin /usr/local/bin /Library/Frameworks/Python.framework/Versions/*/bin; do
        best=
        for p in "$d"/python3.[1-9][0-9]; do
            if [ -x "$p" ] && new_enough "$p"; then best=$p; fi
        done
        if [ -n "$best" ]; then
            echo "$best"
            return
        fi
    done
}

if [ -n "${PYTHON:-}" ]; then
    case $PYTHON in /*) ;; *) fail "PYTHON must be a full path" ;; esac
    new_enough "$PYTHON" || fail "$PYTHON is not Python 3.11 or newer"
    python=$PYTHON
else
    python=$(find_python)
    [ -n "$python" ] || fail "no Python 3.11 or newer found. Install one, then run this again:
  the installer from https://www.python.org/downloads/macos/, or: brew install python"
fi

lib=/usr/local/lib/proxyctl
mkdir -p /usr/local/bin /usr/local/lib /usr/local/share/man/man8 \
    /usr/local/share/zsh/site-functions
rm -rf "$lib.new"
mkdir "$lib.new"
cp -R "$src/src/proxyctl" "$lib.new/proxyctl"
find "$lib.new" -name __pycache__ -type d -prune -exec rm -rf {} +
cp "$src/packaging/macos/uninstall.sh" "$src/packaging/macos/guard-off.sh" "$src/LICENSE" "$lib.new/"
chmod 755 "$lib.new/uninstall.sh" "$lib.new/guard-off.sh"
sed "s|@PYTHON@|$python|" "$src/packaging/macos/proxyctl" > "$lib.new/launcher"
chmod 755 "$lib.new/launcher"
chown -R root:wheel "$lib.new"
rm -rf "$lib"
mv "$lib.new" "$lib"
mv -f "$lib/launcher" /usr/local/bin/proxyctl
cp "$src"/docs/man/*.8 /usr/local/share/man/man8/
/usr/local/bin/proxyctl completion zsh > /usr/local/share/zsh/site-functions/_proxyctl

# After an upgrade: bring the state, the running core and the update job up to date.
if [ -f /var/lib/proxyctl/state.json ]; then
    /usr/local/bin/proxyctl package-hook configure upgrade
fi
echo "installed: $(/usr/local/bin/proxyctl version), with $python"
if [ ! -f /etc/proxyctl/config.toml ]; then
    echo "next: sudo proxyctl init"
fi
