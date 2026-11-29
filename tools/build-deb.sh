#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build a .deb from a meson build directory configured with
#   meson setup BUILDDIR -Dprefix=/usr -Dsystem_helper=true
#
#   tools/build-deb.sh BUILDDIR OUTDIR
set -eu
BUILD=$1
OUT=$2
SRC=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(meson introspect --projectinfo "$BUILD" | python3 -c 'import json,sys; print(json.load(sys.stdin)["version"])')
PKG=systemd-crypt-automount
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT

DESTDIR="$STAGE" meson install -C "$BUILD" --quiet
# Byte-compile at install time (postinst), not in the package.
find "$STAGE" -name __pycache__ -prune -exec rm -rf {} +

install -d "$STAGE/DEBIAN" "$STAGE/usr/share/doc/$PKG"
install -m 644 "$SRC/COPYING" "$STAGE/usr/share/doc/$PKG/copyright"

cat > "$STAGE/DEBIAN/control" <<CTL
Package: $PKG
Version: $VERSION
Architecture: all
Maintainer: un1tz3r0 <un1tz3r0@users.noreply.github.com>
Homepage: https://github.com/un1tz3r0/systemd-crypt-automount
Section: admin
Priority: optional
Depends: python3, python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1 (>= 1.4), gir1.2-secret-1, gir1.2-gudev-1.0, cryptsetup-bin, lvm2, util-linux, polkitd | policykit-1
Recommends: zfsutils-linux
Description: Unlock and mount backups of old systems
 Watches for removable disks holding old Linux installs (ZFS pools with an
 encrypted keystore, or LUKS and LVM volumes), asks for the passphrase and
 mounts them read-only under /mnt. A small root D-Bus helper, started on
 demand by systemd and authorized with polkit, does the mounting.
CTL

cat > "$STAGE/DEBIAN/postinst" <<'SH'
#!/bin/sh
set -e
if [ "$1" = configure ]; then
    python3 -I -m compileall -q /usr/lib/systemd-crypt-automount /usr/share/systemd-crypt-automount || true
    if [ -d /run/systemd/system ]; then
        systemctl daemon-reload || true
        busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig >/dev/null 2>&1 || true
        systemctl try-restart systemd-crypt-automountd.service || true
    fi
fi
SH
cat > "$STAGE/DEBIAN/prerm" <<'SH'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl stop systemd-crypt-automountd.service 2>/dev/null || true
fi
find /usr/lib/systemd-crypt-automount /usr/share/systemd-crypt-automount -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
SH
cat > "$STAGE/DEBIAN/postrm" <<'SH'
#!/bin/sh
set -e
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
fi
SH
chmod 755 "$STAGE/DEBIAN/postinst" "$STAGE/DEBIAN/prerm" "$STAGE/DEBIAN/postrm"

mkdir -p "$OUT"
dpkg-deb --root-owner-group --build "$STAGE" "$OUT/${PKG}_${VERSION}_all.deb"
