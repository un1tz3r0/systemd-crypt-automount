# SPDX-License-Identifier: GPL-3.0-or-later
"""A scripted stand-in for lsblk/zpool/zfs/cryptsetup/lvm/mount.

Used by the tests to check the exact command sequences, and by
``systemd-crypt-automountd --fake SCENARIO`` to run the whole agent UI against
simulated disks without root (``kill -USR2`` unplugs them, ``-USR1`` plugs
them back in). Mount targets are real directories (under a temp base), so
:func:`ops.find_users` sees real processes that ``cd`` into them.
"""

from __future__ import annotations

import json
import os
import shutil
import signal

from .ops import FS, Result

UBUNTU_DATASETS = [
    # name, type, mountpoint, canmount, creation, bootfs-datasets, last-used
    ('{p}', 'filesystem', '/', 'off', 100, None, None),
    ('{p}/ROOT', 'filesystem', 'none', 'off', 100, None, None),
    ('{p}/ROOT/ubuntu_old111', 'filesystem', '/', 'noauto', 100, None, 1600000000),
    ('{p}/ROOT/ubuntu_old111/var', 'filesystem', '/var', 'off', 100, None, None),
    ('{p}/ROOT/ubuntu_old111/var/log', 'filesystem', '/var/log', 'on', 100, None, None),
    ('{p}/ROOT/ubuntu_new222', 'filesystem', '/', 'noauto', 200, None, 1700000000),
    ('{p}/ROOT/ubuntu_new222/var', 'filesystem', '/var', 'off', 200, None, None),
    ('{p}/ROOT/ubuntu_new222/var/log', 'filesystem', '/var/log', 'on', 200, None, None),
    ('{p}/USERDATA', 'filesystem', '/', 'off', 100, None, None),
    ('{p}/USERDATA/alice_aaa', 'filesystem', '/home/alice', 'on', 100, '{p}/ROOT/ubuntu_old111', None),
    ('{p}/USERDATA/alice_bbb', 'filesystem', '/home/alice', 'on', 200, '{p}/ROOT/ubuntu_new222', None),
    ('{p}/USERDATA/root_aaa', 'filesystem', '/root', 'on', 100, '{p}/ROOT/ubuntu_new222', None),
    ('{p}/data', 'filesystem', '/{p}/data', 'on', 100, None, None),
    ('{p}/keystore', 'volume', None, None, 100, None, None),
]


class FakeFS(FS):
    def __init__(self, system):
        self.system = system

    def exists(self, path):
        if path.startswith('/dev/'):
            return path in self.system.devices
        return os.path.exists(path)


class FakeRunner:
    def __init__(self, system):
        self.system = system
        self.log: list[list[str]] = []

    def run(self, argv, *, input=None, timeout=120, check=True):
        self.log.append(list(argv))
        rc, out, err = self.system.handle(list(argv), input)
        if check and rc != 0:
            from .ops import CommandError
            raise CommandError(argv, rc, err)
        return Result(rc, out, err)


class FakeSystem:
    def __init__(self):
        self.disks: list[dict] = []
        self.pools: dict[str, dict] = {}     # guid -> pool
        self.luks: dict[str, dict] = {}      # device path -> container
        self.devices: set[str] = set()
        self.mappings: dict[str, str] = {}   # mapper name -> source device
        self.mounts: dict[str, str] = {}     # target -> source
        self.host_pools = ['rpool']
        self.lvm_autoactivate = False        # emulate LVM's udev autoactivation (read-write)
        self.dm_ro: dict[str, bool] = {}     # active LV dm name -> read-only table
        self.foreign_dm: set[str] = set()    # the host's own dm devices
        self.runner = FakeRunner(self)
        self.fs = FakeFS(self)
        self.on_change = None

    # -- scenarios -------------------------------------------------------------

    @classmethod
    def scenario(cls, name='ubuntu-zfs'):
        s = cls()
        if name in ('ubuntu-zfs', 'all'):
            s.add_zfs_disk()
        if name in ('ubuntu-lvm', 'all'):
            s.add_luks_disk()
        return s

    def add_zfs_disk(self, path='/dev/sdb', model='Samsung Portable SSD T7', pool='rpool',
                     guid='1234567890123456789', passphrase='hunter2', host='oldlaptop'):
        part = f'{path}2'
        self.disks.append({'name': path[5:], 'kname': path[5:], 'path': path, 'type': 'disk', 'fstype': None,
                           'uuid': None, 'label': None, 'partuuid': None, 'size': 1000204886016, 'rm': False,
                           'hotplug': True, 'tran': 'usb', 'model': model, 'serial': 'S5SXNG0', 'mountpoints': [None],
                           'children': [{'name': part[5:], 'kname': part[5:], 'path': part, 'type': 'part',
                                         'fstype': 'zfs_member', 'uuid': guid, 'label': pool,
                                         'partuuid': 'aaaa', 'size': 999000000000, 'rm': False, 'hotplug': True,
                                         'tran': 'usb', 'model': None, 'serial': None, 'mountpoints': [None]}]})
        self.devices |= {path, part}
        ds = {}
        for n, t, mp, cm, cr, bfs, lu in UBUNTU_DATASETS:
            n = n.format(p=pool)
            ds[n] = {'name': n, 'type': t, 'mountpoint': mp.format(p=pool) if mp else None, 'canmount': cm,
                     'creation': cr, 'bfs': bfs.format(p=pool) if bfs else None, 'lu': lu,
                     'encryption': 'aes-256-gcm', 'encryptionroot': pool}
        self.pools[guid] = {'orig': pool, 'guid': guid, 'member': part, 'imported': None, 'readonly': None,
                            'datasets': ds, 'key_loaded': False, 'passphrase': passphrase, 'host': host}

    def add_luks_disk(self, path='/dev/sdc', model='WD Elements', uuid='cafe0000-1111-2222-3333-444455556666',
                      passphrase='hunter2', vg='vgubuntu', host='olddesktop'):
        part = f'{path}3'
        self.disks.append({'name': path[5:], 'kname': path[5:], 'path': path, 'type': 'disk', 'fstype': None,
                           'uuid': None, 'label': None, 'partuuid': None, 'size': 2000398934016, 'rm': False,
                           'hotplug': True, 'tran': 'usb', 'model': model, 'serial': 'WX1', 'mountpoints': [None],
                           'children': [{'name': part[5:], 'kname': part[5:], 'path': part, 'type': 'part',
                                         'fstype': 'crypto_LUKS', 'uuid': uuid, 'label': None, 'partuuid': 'bbbb',
                                         'size': 1999000000000, 'rm': False, 'hotplug': True, 'tran': 'usb',
                                         'model': None, 'serial': None, 'mountpoints': [None]}]})
        self.devices |= {path, part}
        self.luks[part] = {'uuid': uuid, 'passphrase': passphrase, 'vg': vg, 'host': host, 'active': False,
                           'lvs': {'root': ('ext4', 'r00t-uuid'), 'home': ('ext4', 'h0me-uuid'),
                                   'swap_1': ('swap', 'sw4p-uuid')}}

    def unplug(self):
        for d in self.disks:
            self.devices.discard(d['path'])
            for c in d['children']:
                self.devices.discard(c['path'])
        self._changed()

    def plug(self):
        for d in self.disks:
            self.devices.add(d['path'])
            for c in d['children']:
                self.devices.add(c['path'])
        self._changed()

    def _changed(self):
        if self.on_change:
            self.on_change()

    def serve_controls(self, helper):
        from gi.repository import GLib
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGUSR1, lambda: self.plug() or True)
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, signal.SIGUSR2, lambda: self.unplug() or True)

    # -- command emulation -----------------------------------------------------

    def handle(self, argv, input):
        cmd = argv[0]
        fn = getattr(self, f'_cmd_{cmd.replace("-", "_")}', None)
        if fn is None:
            return 127, '', f'{cmd}: not emulated'
        return fn(argv[1:], input)

    def _blk_tree(self):
        tree = []
        for d in self.disks:
            if d['path'] not in self.devices:
                continue
            d = json.loads(json.dumps(d))
            for c in d['children']:
                lk = self.luks.get(c['path'])
                if lk and lk['active']:
                    mname = lk['active']
                    m = {'name': mname, 'kname': 'dm-1', 'path': f'/dev/mapper/{mname}', 'type': 'crypt',
                         'fstype': 'LVM2_member', 'uuid': 'pv-uuid', 'label': None, 'partuuid': None,
                         'size': 1, 'rm': False, 'hotplug': False, 'tran': None, 'model': None,
                         'serial': None, 'mountpoints': [None], 'children': []}
                    if lk.get('vg_active'):
                        for lv, (fst, uu) in lk['lvs'].items():
                            m['children'].append({'name': f'{lk["vg"]}-{lv}', 'kname': f'dm-{lv}',
                                                  'path': f'/dev/mapper/{lk["vg"]}-{lv}', 'type': 'lvm',
                                                  'fstype': fst, 'uuid': uu, 'label': None, 'partuuid': None,
                                                  'size': 1, 'rm': False, 'hotplug': False, 'tran': None,
                                                  'model': None, 'serial': None, 'mountpoints': [None]})
                    c['children'] = [m]
            tree.append(d)
        return tree

    def _cmd_lsblk(self, args, _):
        tree = self._blk_tree()
        paths = [a for a in args if a.startswith('/dev/')]
        if paths:
            found = []

            def walk(n):
                if n['path'] in paths:
                    found.append(n)
                for c in n.get('children', []):
                    walk(c)
            for n in tree:
                walk(n)
            tree = found
        return 0, json.dumps({'blockdevices': tree}), ''

    def _cmd_zdb(self, args, _):
        p = next((p for p in self.pools.values() if p['member'] == args[-1]), None)
        if not p or args[-1] not in self.devices:
            return 1, '', 'failed to unpack label'
        return 0, (f"------------------------------------\nLABEL 0\n------------------------------------\n"
                   f"    version: 5000\n    name: '{p['orig']}'\n    state: 0\n    hostname: '{p['host']}'\n"), ''

    def _cmd_udevadm(self, *_):
        return 0, '', ''

    def _cmd_zpool(self, args, input):
        sub = args[0]
        if sub == 'import' and len(args) == 1:
            out = []
            for p in self.pools.values():
                if p['imported'] or p['member'] not in self.devices:
                    continue
                out.append(f"   pool: {p['orig']}\n     id: {p['guid']}\n  state: ONLINE\n"
                           " status: The pool was last accessed by another system.\n"
                           " action: The pool can be imported using its name or numeric identifier and\n"
                           "\tthe '-f' flag.\n   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-EY\n"
                           f" config:\n\n\t{p['orig']}      ONLINE\n\t  {p['member'][5:]}  ONLINE\n")
            return (0, '\n'.join(out), '') if out else (1, '', 'no pools available to import')
        if sub == 'import':
            guid, name = args[-2], args[-1]
            p = self.pools.get(guid)
            if not p or p['member'] not in self.devices:
                return 1, '', 'cannot import: no such pool available'
            if '-f' not in args:
                return 1, '', 'cannot import: pool was previously in use from another system'
            alt = args[args.index('-R') + 1]
            p.update(imported=name, readonly='readonly=on' in args, altroot=alt)
            self.devices.add(f'/dev/zvol/{name}/keystore')
            return 0, '', ''
        if sub == 'list':
            names = list(self.host_pools) + [p['imported'] for p in self.pools.values() if p['imported']]
            if args[-1] in names and args[-2] == 'health':
                p = next((p for p in self.pools.values() if p['imported'] == args[-1]), None)
                return 0, ('UNAVAIL' if p and p['member'] not in self.devices else 'ONLINE') + '\n', ''
            return 0, '\n'.join(names) + '\n', ''
        if sub == 'get':
            return 0, '-\n', ''
        if sub == 'export':
            name = args[-1]
            p = next((p for p in self.pools.values() if p['imported'] == name), None)
            if not p:
                return 1, '', f"cannot open '{name}': no such pool"
            if any(src.split('/')[0] == name for src in self.mounts.values()):
                return 1, '', 'cannot export: pool is busy'
            p.update(imported=None, key_loaded=False)
            self.devices.discard(f'/dev/zvol/{name}/keystore')
            return 0, '', ''
        return 1, '', 'unsupported'

    def _pool_by_name(self, name):
        return next((p for p in self.pools.values() if p['imported'] == name.split('/')[0]), None)

    def _cmd_zfs(self, args, input):
        sub = args[0]
        if sub == 'list':
            p = self._pool_by_name(args[-1])
            rows = []
            for d in p['datasets'].values():
                name = p['imported'] + d['name'][len(p['orig']):]
                mp = d['mountpoint']
                if mp not in (None, 'none', 'legacy'):
                    mp = p['altroot'] + (mp if mp != '/' else '')
                ks = 'available' if p['key_loaded'] else 'unavailable'
                er = p['imported'] if d['type'] else '-'
                rows.append('\t'.join(str(v) if v is not None else '-' for v in (
                    name, d['type'], mp if d['type'] == 'filesystem' else '-', d['canmount'] or '-',
                    d['encryption'], er, ks, 'file:///run/keystore/' + p['orig'] + '/system.key'
                    if name == p['imported'] else 'none', 'raw', d['creation'],
                    d['bfs'].replace(p['orig'], p['imported'], 1) if d['bfs'] else '-', d['lu'] or '-')))
            return 0, '\n'.join(rows) + '\n', ''
        if sub == 'load-key':
            p = self._pool_by_name(args[-1])
            loc = args[args.index('-L') + 1]
            path = loc[len('file://'):]
            if not os.path.exists(path):
                return 1, '', f'Failed to open key material file: {path}'
            if open(path).read() != 'raw-key-' + p['guid']:
                return 255, '', 'Key load error: Incorrect key provided'
            p['key_loaded'] = True
            return 0, '', ''
        return 1, '', 'unsupported'

    def _cmd_cryptsetup(self, args, input):
        if args[0] == 'open':
            dev, name = args[-2], args[-1]
            if dev.startswith('/dev/zvol/'):
                p = self._pool_by_name(dev[len('/dev/zvol/'):])
                if input != p['passphrase']:
                    return 2, '', 'No key available with this passphrase.'
                self.mappings[name] = dev
                self.devices.add(f'/dev/mapper/{name}')
                return 0, '', ''
            lk = self.luks.get(dev)
            if not lk or dev not in self.devices:
                return 4, '', 'Device does not exist'
            if input != lk['passphrase']:
                return 2, '', 'No key available with this passphrase.'
            lk['active'] = name
            self.mappings[name] = dev
            self.devices.add(f'/dev/mapper/{name}')
            if self.lvm_autoactivate and lk.get('vg'):
                self._set_vg(lk, True, ro=False)
            return 0, '', ''
        if args[0] == 'close':
            name = args[-1]
            if any(src == f'/dev/mapper/{name}' for src in self.mounts.values()):
                return 5, '', 'Device is still in use.'
            lk = self.luks.get(self.mappings.get(name))
            if lk and lk.get('vg_active'):
                return 5, '', f'device-mapper: remove ioctl on {name}  failed: Device or resource busy'
            dev = self.mappings.pop(name, None)
            if dev is None:
                return 4, '', 'Device not active'
            self.devices.discard(f'/dev/mapper/{name}')
            if dev in self.luks:
                self.luks[dev]['active'] = False
            return 0, '', ''
        return 1, '', 'unsupported'

    def _lk_for(self, mapped):
        name = mapped.rsplit('/', 1)[-1]
        return self.luks.get(self.mappings.get(name))

    def _cmd_pvs(self, args, _):
        lk = self._lk_for(args[args.index('--devices') + 1])
        return 0, f'  {lk["vg"]}\n', ''

    def _cmd_lvs(self, args, _):
        lk = self._lk_for(args[args.index('--devices') + 1])
        return 0, ''.join(f'  {lv}\n' for lv in lk['lvs']), ''

    def _set_vg(self, lk, on, ro=False):
        lk['vg_active'] = on
        for lv in lk['lvs']:
            name = f'{lk["vg"]}-{lv}'
            if on:
                self.devices.add(f'/dev/mapper/{name}')
                self.dm_ro[name] = ro
            else:
                self.devices.discard(f'/dev/mapper/{name}')
                self.dm_ro.pop(name, None)

    def _cmd_vgchange(self, args, _):
        lk = self._lk_for(args[args.index('--devices') + 1])
        if '-ay' in args:
            if not lk.get('vg_active'):  # like LVM: activating an active LV changes nothing
                self._set_vg(lk, True, ro=any('read_only_volume_list' in a for a in args))
        else:
            self._set_vg(lk, False)
        return 0, '', ''

    def _lk_for_lv(self, name):
        return next((lk for lk in self.luks.values()
                     if lk.get('vg_active') and name in (f'{lk["vg"]}-{lv}' for lv in lk['lvs'])), None)

    def _cmd_dmsetup(self, args, _):
        name = args[-1]
        if args[0] == 'deps':
            if name in self.foreign_dm:
                return 0, ' 1 dependencies\t: (nvme0n1p3)\n', ''
            lk = self._lk_for_lv(name)
            return (0, f' 1 dependencies\t: ({lk["active"]})\n', '') if lk else (1, '', 'Device does not exist.')
        if args[0] == 'info':
            if name not in self.dm_ro:
                return 1, '', 'Device does not exist.'
            return 0, 'L--r\n' if self.dm_ro[name] else 'L--w\n', ''
        self.devices.discard(f'/dev/mapper/{name}')
        self.dm_ro.pop(name, None)
        lk = next((lk for lk in self.luks.values() if lk.get('vg_active') and not any(
            f'/dev/mapper/{lk["vg"]}-{lv}' in self.devices for lv in lk['lvs'])), None)
        if lk:
            lk['vg_active'] = False
        return 0, '', ''

    def _cmd_mount(self, args, _):
        src, target = args[-2], args[-1]
        if not os.path.isdir(target):
            return 32, '', f'mount point {target} does not exist'
        if target in self.mounts:
            return 32, '', f'{target} already mounted'
        if src.startswith('/dev/') and src not in self.devices:
            return 32, '', f'special device {src} does not exist'
        if '-t' in args and args[args.index('-t') + 1] == 'zfs':
            p = self._pool_by_name(src)
            if not p['key_loaded']:
                return 1, '', 'encryption key not loaded'
        self.mounts[target] = src
        # Give the mounted filesystem some content.
        if src.startswith('/dev/mapper/fc-ks-'):
            guid = src[len('/dev/mapper/fc-ks-'):]
            with open(os.path.join(target, 'system.key'), 'w') as f:
                f.write('raw-key-' + guid)
        elif src.endswith('-root'):
            lk = next(v for v in self.luks.values() if src.endswith(f'{v["vg"]}-root'))
            os.makedirs(os.path.join(target, 'etc'), exist_ok=True)
            os.makedirs(os.path.join(target, 'home'), exist_ok=True)
            for fn, text in (('os-release', 'NAME="Ubuntu"\n'), ('hostname', lk['host'] + '\n'),
                             ('fstab', f'/dev/mapper/{lk["vg"]}-root / ext4 errors=remount-ro 0 1\n'
                                       f'/dev/mapper/{lk["vg"]}-home /home ext4 defaults 0 2\n'
                                       f'/dev/mapper/{lk["vg"]}-swap_1 none swap sw 0 0\n')):
                with open(os.path.join(target, 'etc', fn), 'w') as f:
                    f.write(text)
        self._marker(target, src)
        return 0, '', ''

    def _marker(self, target, src):
        try:
            with open(os.path.join(target, '.fake-mounted-from'), 'w') as f:
                f.write(src)
        except OSError:
            pass

    def _cmd_umount(self, args, _):
        target = args[-1]
        if target not in self.mounts:
            return 32, '', f'{target}: not mounted.'
        if any(t != target and t.startswith(target + '/') for t in self.mounts):
            return 32, '', f'{target}: target is busy.'
        self.mounts.pop(target)
        # Unmounting hides the filesystem's contents again.
        for n in os.listdir(target):
            p = os.path.join(target, n)
            if not any(t == p or t.startswith(p + '/') for t in self.mounts):
                shutil.rmtree(p) if os.path.isdir(p) and not os.path.islink(p) else os.unlink(p)
        return 0, '', ''
