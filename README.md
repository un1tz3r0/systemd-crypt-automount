# systemd-crypt-automount

A small GNOME agent that notices removable disks holding backups of old
Linux systems, asks for the passphrase and mounts them read-only.
Originally part of [Funnelcake](https://github.com/un1tz3r0/funnelcake).

`systemd-crypt-automount` runs in the background from login and watches for
backups of old systems on removable disks:

- **ZFS pools**, including Ubuntu's encrypted root: a LUKS-encrypted
  `POOL/keystore` zvol holding the raw key for the pool. When every disk of
  a pool is present, it asks for the passphrase, opens the keystore, loads
  the key **from the backup's own keystore** (never from
  `/run/keystore/...`, which is where the host keeps *its* key), closes the
  keystore again and mounts the tree.
- **LUKS volumes** (Ubuntu's "encrypt with LVM" layout and plain LUKS): it
  unlocks the volume, activates its LVM volume group (restricted to that
  device), finds the root filesystem and mounts the rest where the backup's
  own `/etc/fstab` puts them.

Everything is mounted **read-only** by default, with no journal or ZIL
replay, under `/mnt/NAME`:

- A pool whose name clashes with one in use (a backup `rpool` on an
  Ubuntu-on-ZFS host) is imported as `rpool-HOSTNAME`, taken from the
  pool label.
- Mount points that already begin with `/POOL` or `/mnt/POOL` are not
  prefixed again.
- Only the active boot environment is mounted. Others can be added from the
  unlock dialog, and appear as `/mnt/NAME@ENV`.
- Datasets whose mount point another dataset already took go to
  `/mnt/NAME@alt/`.

Passphrases can be remembered in the GNOME keyring until logout, for an
hour, a day, a week or forever. **Eject** stops programs using the drive
(after asking), unmounts it, exports the pool and closes LVM and LUKS. If a
drive is unplugged while mounted, it offers the same cleanup. Pools are
imported with `failmode=continue`, so I/O on a vanished disk fails instead
of hanging. If [Funnelcake](https://github.com/un1tz3r0/funnelcake) is
installed, **Scan with Funnelcake** opens the mounted tree in it.

Mounting needs root, so the work is done by a small system D-Bus service,
`systemd-crypt-automountd`. It is started on demand by systemd and
authorizes each call with polkit. The defaults match udisks2: the user at
the console may mount read-only and eject; writable mounts and stopping
other users' programs ask for an administrator password. Its code runs from
a root-owned copy, never from a user-writable install.

## Install

Requirements: Python 3.11+, PyGObject, GTK 4.10+, libadwaita 1.4+, libsecret
and GUdev typelibs; `cryptsetup`, `lvm2`, and `zfsutils-linux` for ZFS pools.

**Debian/Ubuntu:** download the `.deb` from the
[releases page](https://github.com/un1tz3r0/systemd-crypt-automount/releases)
and `sudo apt install ./systemd-crypt-automount_*_all.deb`. It includes the
root helper.

**From source, system-wide:**

```sh
meson setup _build -Dprefix=/usr -Dsystem_helper=true
meson test -C _build
sudo meson install -C _build
```

**From source, for one user** (the helper still needs root):

```sh
meson setup _build --prefix ~/.local
meson install -C _build
sudo tools/install-helper.sh            # or: ... uninstall
```

## Development

`python3 -m systemd_crypt_automount.helper --fake all --base /tmp/mnt` (from
`src/`) simulates a ZFS disk and a LUKS+LVM disk on the session bus. Run the
agent against it with
`SYSTEMD_CRYPT_AUTOMOUNT_BUS=session meson devenv -C _build systemd-crypt-automount`.
`kill -USR2` the helper to unplug the disks, `-USR1` to plug them back in.

## Releases

The version in `meson.build` is the release version. CI builds a source
tarball and a `.deb` for every pull request. When a pull request that
changes the version to one with no tag yet is merged into `main`, the
release workflow tags the merge commit `vX.Y.Z` and publishes a GitHub
release with the artifacts CI built for that pull request.

## Layout

```
src/systemd_crypt_automount/  helper (root, no GTK: api, model, ops, helper), agent (GTK), secrets, fake
data/                         desktop file, metainfo, GSettings schema, icon
data/helper/                  system bus policy, activation file, systemd unit, polkit actions, launcher
tools/install-helper.sh       installs the root helper next to a user install
tools/build-deb.sh            packages a meson build as a .deb
tests/                        pytest, against a simulated system
```

## License

GPL-3.0-or-later.
