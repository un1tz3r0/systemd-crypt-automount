# SPDX-License-Identifier: GPL-3.0-or-later
"""Pure parsing and mount planning for the helper. No I/O, so it is tested
directly against captured tool output.

Mount layout for a backup whose (possibly renamed) pool is ``NAME``::

    /mnt/NAME/...            the active boot environment and its user data
    /mnt/NAME@ENV/...        other boot environments (only if mounted on demand)
    /mnt/NAME@alt/DATASET    datasets whose mount point another one already took
    /mnt/NAME@legacy/DATASET mountpoint=legacy datasets

Mount points that already start with ``/NAME`` (or a stale ``/mnt/NAME``
from an earlier altroot import) are not prefixed again, so there is never
``/mnt/rpool/rpool/...`` or ``/mnt/rpool/mnt/rpool/...``. The ``@`` siblings
exist because a read-only parent can't get new directories inside it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

VDEV_GROUP = re.compile(r'^(mirror|raidz[123]?|draid[123]?\S*|spare|replacing|indirect)(-\d+)?$')
SECTION = {'logs', 'cache', 'spares', 'special', 'dedup'}
MOUNTABLE_SKIP = {'swap', 'LVM2_member', 'crypto_LUKS', 'zfs_member', None, ''}


# -- zpool import -------------------------------------------------------------

@dataclass
class ImportablePool:
    name: str
    guid: str
    state: str
    status: str = ''
    action: str = ''
    devices: list[str] = field(default_factory=list)  # leaf vdev names as zpool shows them
    missing: list[str] = field(default_factory=list)
    hostname: str | None = None

    @property
    def complete(self) -> bool:
        return self.state == 'ONLINE' and not self.missing

    @property
    def needs_force(self) -> bool:
        return "'-f'" in self.action or 'another system' in self.status


def parse_zpool_import(text: str) -> list[ImportablePool]:
    """Parse the human output of ``zpool import`` (it has no JSON mode)."""
    raw: list[dict] = []
    cur = key = None
    in_config = False
    for line in text.splitlines():
        m = re.match(r'^\s*(pool|id|state|status|action|see|config|comment|errors):\s?(.*)$', line)
        if m and not (in_config and line.startswith('\t')):
            k, v = m.groups()
            if k == 'pool':
                cur = {'name': v.strip(), 'f': {}, 'config': []}
                raw.append(cur)
            elif cur is not None:
                cur['f'][k] = v.strip()
            key, in_config = k, k == 'config'
            continue
        if cur is None or not line.strip():
            continue
        if in_config and line.startswith('\t'):
            cur['config'].append(line[1:])
        elif key and line[:1] in '\t ':
            cur['f'][key] = (cur['f'].get(key, '') + ' ' + line.strip()).strip()

    pools = []
    for r in raw:
        f = r['f']
        rows = []
        for line in r['config']:
            parts = line.split()
            indent = len(line) - len(line.lstrip(' '))
            rows.append((indent, parts[0], parts[1] if len(parts) > 1 else ''))
        devices, missing = [], []
        for i, (indent, name, state) in enumerate(rows):
            if i == 0 or name in SECTION or VDEV_GROUP.match(name):
                continue
            if i + 1 < len(rows) and rows[i + 1][0] > indent:
                continue  # interior node
            devices.append(name)
            if state in ('UNAVAIL', 'FAULTED', 'REMOVED', 'OFFLINE'):
                missing.append(name)
        status = f.get('status', '')
        host = re.search(r"hostname\s+'([^']+)'|[Ll]ast accessed by (\S+) \(hostid", status + ' ' + f.get('action', ''))
        pools.append(ImportablePool(name=r['name'], guid=f.get('id', ''), state=f.get('state', ''),
                                    status=status, action=f.get('action', ''), devices=devices,
                                    missing=missing, hostname=(host.group(1) or host.group(2)) if host else None))
    return pools


def label_hostname(zdb_label: str) -> str | None:
    """The host that last imported a pool, from ``zdb -l DEVICE``."""
    m = re.search(r"^\s*hostname:\s*'([^']*)'", zdb_label, re.M)
    return m.group(1) or None if m else None


# -- lsblk ---------------------------------------------------------------------

def parse_lsblk(text: str) -> list[dict]:
    """Flatten ``lsblk -J`` output. Each node gains ``disk`` (its top-level
    ancestor's record), ``parent`` (path) and ``has_children``."""
    out: list[dict] = []

    def walk(node, disk, parent):
        node = dict(node)
        kids = node.pop('children', None) or []
        for k in ('rm', 'hotplug'):
            node[k] = node.get(k) in (True, '1', 1)
        node['disk'] = disk or node
        node['parent'] = parent
        node['has_children'] = bool(kids)
        out.append(node)
        for kid in kids:
            walk(kid, node['disk'], node.get('path'))

    for dev in json.loads(text or '{}').get('blockdevices', []):
        walk(dev, None, None)
    return out


def removable(node: dict) -> bool:
    d = node['disk']
    return bool(node['hotplug'] or node['rm'] or d.get('hotplug') or d.get('rm')
                or d.get('tran') in ('usb', 'ieee1394', 'sdio'))


def disk_info(node: dict) -> dict:
    d = node['disk']
    return {'path': d.get('path'), 'model': (d.get('model') or '').strip() or None,
            'size': d.get('size'), 'serial': d.get('serial'), 'tran': d.get('tran'),
            'removable': removable(node)}


def luks_candidates(nodes: list[dict], crypttab_uuids: set[str]) -> list[dict]:
    """Closed LUKS containers on removable disks, excluding zvols (our own
    keystores show up as ``zd*``) and anything the host's crypttab owns."""
    out = []
    for n in nodes:
        if n.get('fstype') != 'crypto_LUKS' or n['has_children']:
            continue
        if (n.get('kname') or '').startswith('zd') or n.get('uuid') in crypttab_uuids:
            continue
        if not removable(n):
            continue
        out.append(n)
    return out


def parse_crypttab_uuids(text: str) -> set[str]:
    uuids = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and not parts[0].startswith('#'):
            for spec in parts[1:2]:
                if spec.startswith('UUID='):
                    uuids.add(spec[5:])
    return uuids


# -- zfs list ------------------------------------------------------------------

ZFS_COLUMNS = ('name', 'type', 'mountpoint', 'canmount', 'encryption', 'encryptionroot',
               'keystatus', 'keylocation', 'keyformat', 'creation',
               'com.ubuntu.zsys:bootfs-datasets', 'com.ubuntu.zsys:last-used')


def parse_zfs_list(text: str, columns=ZFS_COLUMNS) -> list[dict]:
    rows = []
    for line in text.splitlines():
        if line.strip():
            vals = line.split('\t')
            rows.append({c: (None if v == '-' else v) for c, v in zip(columns, vals)})
    return rows


def strip_altroot(mountpoint: str, altroot: str | None) -> str:
    if altroot and altroot != '/' and (mountpoint == altroot or mountpoint.startswith(altroot + '/')):
        return mountpoint[len(altroot):] or '/'
    return mountpoint


def dedupe_prefix(mountpoint: str, orig_pool: str) -> str:
    """Drop a leading ``/mnt/POOL`` or ``/POOL`` so the pool name isn't
    repeated once the tree is placed under ``/mnt/POOL``."""
    for pfx in (f'/mnt/{orig_pool}', f'/{orig_pool}'):
        if mountpoint == pfx or mountpoint.startswith(pfx + '/'):
            return mountpoint[len(pfx):] or '/'
    return mountpoint


def join(root: str, mp: str) -> str:
    return root if mp in ('/', '') else root.rstrip('/') + mp


def _int(v, default=0):
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


@dataclass
class MountPlan:
    mounts: list[tuple[str, str]]          # (dataset/device, target), parents first
    skipped: list[tuple[str, str]]         # (dataset/device, reason)
    environments: list[str]                # all boot environments found
    active_env: str | None


def boot_environments(datasets: list[dict], pool: str) -> list[dict]:
    pfx = f'{pool}/ROOT/'
    return [d for d in datasets if d['type'] == 'filesystem' and d['name'].startswith(pfx)
            and '/' not in d['name'][len(pfx):]]


def pick_active_env(envs: list[dict], bootfs: str | None) -> str | None:
    if not envs:
        return None
    names = {e['name'] for e in envs}
    if bootfs in names:
        return bootfs
    return max(envs, key=lambda e: (_int(e.get('com.ubuntu.zsys:last-used')), _int(e.get('creation'))))['name']


def plan_zfs(datasets: list[dict], *, pool: str, orig_pool: str, altroot: str | None,
             base: str = '/mnt', bootfs: str | None = None,
             extra_envs: tuple[str, ...] = ()) -> MountPlan:
    """Decide where every dataset of an imported pool should be mounted.

    Mounts the active boot environment (``bootfs``, else most recently used
    or created) plus everything not tied to another environment. Datasets of
    other environments are mounted only if named in *extra_envs*.
    """
    root = f'{base}/{pool}'
    envs = boot_environments(datasets, pool)
    active = pick_active_env(envs, bootfs)
    env_names = [e['name'] for e in envs]

    def env_of(d):
        for e in env_names:
            if d['name'] == e or d['name'].startswith(e + '/'):
                return e
        assoc = d.get('com.ubuntu.zsys:bootfs-datasets')
        if assoc:
            listed = [a.strip() for a in assoc.split(',') if a.strip()]
            if active in listed:
                return active
            for e in listed:
                if e in env_names:
                    return e
        return None

    wanted: list[tuple[dict, str]] = []
    skipped: list[tuple[str, str]] = []
    for d in datasets:
        name = d['name']
        if d['type'] != 'filesystem':
            continue
        mp, canmount = d.get('mountpoint') or 'none', d.get('canmount') or 'on'
        if canmount == 'off':
            continue  # container only; children carry their own mount points
        if mp == 'none':
            skipped.append((name, 'no mount point'))
            continue
        if d.get('keystatus') == 'unavailable':
            skipped.append((name, 'encryption key not loaded'))
            continue
        env = env_of(d)
        if env and env != active and env not in extra_envs:
            skipped.append((name, f'other boot environment {env.rsplit("/", 1)[-1]}'))
            continue
        if mp == 'legacy':
            target = f'{root}@legacy/{name.replace("/", "_")}'
        else:
            rel = dedupe_prefix(strip_altroot(mp, altroot), orig_pool)
            env_root = root if env in (None, active) else f'{root}@{env.rsplit("/", 1)[-1]}'
            target = join(env_root, rel)
        wanted.append((d, target))

    # Several datasets may claim the same path (zsys user-data clones, a
    # stray copy of a BE). Prefer the active environment's, then the newest.
    by_target: dict[str, list[dict]] = {}
    for d, t in wanted:
        by_target.setdefault(t, []).append(d)
    mounts = []
    for t, ds in by_target.items():
        ds.sort(key=lambda d: (env_of(d) == active, _int(d.get('creation'))), reverse=True)
        mounts.append((ds[0]['name'], t))
        for d in ds[1:]:
            mounts.append((d['name'], f'{root}@alt/{d["name"].replace("/", "_")}'))
    mounts.sort(key=lambda m: (m[1].count('/'), m[1]))
    return MountPlan(mounts, skipped, env_names, active)


def encryption_roots(datasets: list[dict]) -> list[dict]:
    """Encryption roots whose key isn't loaded yet."""
    return [d for d in datasets if d.get('encryptionroot') == d['name']
            and d.get('keystatus') == 'unavailable']


def remap_keylocation(keylocation: str | None, orig_pool: str, keystore_dir: str | None) -> str | None:
    """Point an Ubuntu ``file:///run/keystore/POOL/...`` key at our private
    copy of the backup's keystore. Never returns a path outside it: the host
    keeps its *own* key at exactly that path when it is also Ubuntu-on-ZFS."""
    if not keylocation or not keylocation.startswith('file://') or not keystore_dir:
        return None
    path = keylocation[len('file://'):]
    for pfx in (f'/run/keystore/{orig_pool}/', '/run/keystore/'):
        if path.startswith(pfx):
            rest = path[len(pfx):]
            if pfx == '/run/keystore/':
                rest = rest.split('/', 1)[-1]
            return f'file://{keystore_dir}/{rest}'
    return f'file://{keystore_dir}/{path.rsplit("/", 1)[-1]}'


def unique_name(want: str, taken: set[str]) -> str:
    want = re.sub(r'[^A-Za-z0-9._-]+', '-', want).strip('-.') or 'backup'
    if want not in taken:
        return want
    for i in range(2, 1000):
        if f'{want}-{i}' not in taken:
            return f'{want}-{i}'
    raise ValueError('no free name')


# -- fstab-driven layout for LUKS/LVM roots ------------------------------------

def parse_fstab(text: str) -> list[tuple[str, str, str, str]]:
    out = []
    for line in text.splitlines():
        line = line.split('#', 1)[0].strip()
        parts = line.split()
        if len(parts) >= 3:
            out.append((parts[0], parts[1].replace('\\040', ' '), parts[2],
                        parts[3] if len(parts) > 3 else 'defaults'))
    return out


def fs_matches(spec: str, fs: dict) -> bool:
    for key, field_ in (('UUID=', 'uuid'), ('LABEL=', 'label'), ('PARTUUID=', 'partuuid')):
        if spec.startswith(key):
            return spec[len(key):] == (fs.get(field_) or '')
    return spec in fs.get('aliases', ())


def lvm_aliases(path: str, vg: str | None, lv: str | None) -> tuple[str, ...]:
    if not (vg and lv):
        return (path,)
    dm = f'{vg.replace("-", "--")}-{lv.replace("-", "--")}'
    return (path, f'/dev/mapper/{dm}', f'/dev/{vg}/{lv}')


def plan_fstab(root_fs: dict, fstab: list[tuple[str, str, str, str]], filesystems: list[dict],
               root: str) -> MountPlan:
    """Mount *root_fs* at *root* and the backup's other filesystems where its
    own fstab put them. Unreferenced ones go to ``ROOT@NAME``."""
    mounts = [(root_fs['path'], root)]
    used = {root_fs['path']}
    for spec, mp, fstype, _opts in fstab:
        if fstype in ('swap', 'none') or mp in ('/', 'none') or not mp.startswith('/'):
            continue
        for fs in filesystems:
            if fs['path'] not in used and fs_matches(spec, fs):
                mounts.append((fs['path'], join(root, mp)))
                used.add(fs['path'])
                break
    for fs in filesystems:
        if fs['path'] not in used:
            mounts.append((fs['path'], f'{root}@{fs.get("name") or fs["path"].rsplit("/", 1)[-1]}'))
    mounts.sort(key=lambda m: (m[1].count('/'), m[1]))
    return MountPlan(mounts, [], [], None)


def mount_options(fstype: str | None, readonly: bool) -> str:
    opts = ['nosuid', 'nodev']
    if readonly:
        opts.insert(0, 'ro')
        # Don't replay journals: that would write to the backup.
        opts += {'ext3': ['noload'], 'ext4': ['noload'], 'xfs': ['norecovery'],
                 'btrfs': ['rescue=nologreplay']}.get(fstype or '', [])
    return ','.join(opts)
