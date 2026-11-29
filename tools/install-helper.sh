#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Install (or remove) the root half of systemd-crypt-automount, for when the
# agent itself is installed somewhere D-Bus/systemd/polkit don't look (e.g.
# ~/.local). Packaged installs (meson -Dprefix=/usr -Dsystem_helper=true, or
# the .deb from the releases page) don't need this.
#
#   sudo tools/install-helper.sh            install / update
#   sudo tools/install-helper.sh uninstall  remove
#
# The helper runs as root, so its code is *copied* into a root-owned
# directory and run with `python3 -I`. It must never import from the
# user-writable ~/.local install, or any user could get root.
#
# Files:
#   $PREFIX/lib/systemd-crypt-automount/systemd_crypt_automount/*.py   helper code (no GTK)
#   $PREFIX/libexec/systemd-crypt-automountd                           launcher
#   $PREFIX/share/dbus-1/system-services/...                           D-Bus activation
#   /etc/dbus-1/system.d/...                                           D-Bus policy
#   /etc/systemd/system/systemd-crypt-automountd.service
#   /usr/share/polkit-1/actions/...                                    polkit actions (the only path polkit reads)
set -eu

PREFIX=${PREFIX:-/usr/local}
NAME=io.github.un1tz3r0.SystemdCryptAutomount.Helper
UNITNAME=systemd-crypt-automountd.service
SRC=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
LIB=$PREFIX/lib/systemd-crypt-automount
PKG=$LIB/systemd_crypt_automount
EXE=$PREFIX/libexec/systemd-crypt-automountd
SVC=$PREFIX/share/dbus-1/system-services/$NAME.service
CONF=/etc/dbus-1/system.d/$NAME.conf
UNIT=/etc/systemd/system/$UNITNAME
POLICY=/usr/share/polkit-1/actions/$NAME.policy

if [ "$(id -u)" != 0 ]; then
    echo "This installs system files; run it with sudo." >&2
    exit 1
fi

reload() {
    systemctl daemon-reload
    # Make the bus pick up the new policy and activation files.
    busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 \
        || systemctl reload dbus 2>/dev/null || true
}

case "${1:-install}" in
install)
    for tool in zpool zfs cryptsetup lvm lsblk udevadm mount umount; do
        command -v "$tool" >/dev/null || echo "warning: $tool not found; some backups can't be mounted" >&2
    done
    /usr/bin/python3 -c 'import gi; gi.require_version("GUdev", "1.0")' 2>/dev/null \
        || echo "warning: GUdev typelib missing (gir1.2-gudev-1.0): hot-plug won't be noticed" >&2

    install -d -m 755 "$PKG"
    for f in __init__ api model ops helper; do
        install -m 644 "$SRC/src/systemd_crypt_automount/$f.py" "$PKG/$f.py"
    done
    rm -rf "$PKG/__pycache__"
    /usr/bin/python3 -I -m compileall -q "$PKG"

    install -d -m 755 "$(dirname "$EXE")"
    sed "s|@helperlibdir@|$LIB|" "$SRC/data/helper/systemd-crypt-automountd.in" > "$EXE.tmp"
    chmod 755 "$EXE.tmp"
    mv "$EXE.tmp" "$EXE"

    install -D -m 644 "$SRC/data/helper/$NAME.service" "$SVC"
    install -D -m 644 "$SRC/data/helper/$NAME.conf" "$CONF"
    install -D -m 644 "$SRC/data/helper/$NAME.policy" "$POLICY"
    sed "s|@libexecdir@|$PREFIX/libexec|" "$SRC/data/helper/$UNITNAME.in" > "$UNIT"
    chmod 644 "$UNIT"
    reload
    # Restart a running helper so it uses the new code.
    systemctl try-restart "$UNITNAME"
    echo "Installed. The helper starts on demand when systemd-crypt-automount connects."
    ;;
uninstall)
    systemctl stop "$UNITNAME" 2>/dev/null || true
    rm -rf "$LIB"
    rm -f "$EXE" "$SVC" "$CONF" "$UNIT" "$POLICY"
    reload
    echo "Removed. Anything it had mounted stays mounted until you unmount it."
    ;;
*)
    echo "usage: $0 [install|uninstall]" >&2
    exit 2
    ;;
esac
