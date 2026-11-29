# SPDX-License-Identifier: GPL-3.0-or-later
"""Privileged operations: discover, import/unlock/mount, and tear down.

Runs as root inside the helper. Every external command goes through a
:class:`Runner`, so tests can substitute a scripted fake and assert on the
exact command sequence. Every resource created (pool import, dm mapping,
LVM activation, mount, directory) is recorded in a state file under
``/run`` *before* moving on, so ejecting after a partial failure, or after
the helper restarts, cleans up exactly what was set up.
"""

from __future__ import annotations

import errno
import json
import os
import pwd
import re
import signal
import subprocess
import threading
import time
from dataclasses import dataclass

from . import model

LSBLK_COLUMNS = 'NAME,KNAME,PATH,TYPE,FSTYPE,UUID,LABEL,PARTUUID,SIZE,RM,HOTPLUG,TRAN,MODEL,SERIAL,MOUNTPOINTS'
GONE_HEALTH = {'UNAVAIL', 'SUSPENDED', 'FAULTED', 'REMOVED'}


class OpsError(Exception):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class CommandError(OpsError):
    def __init__(self, argv, returncode, stderr):
        self.argv, self.returncode, self.stderr = argv, returncode, stderr.strip()
        super().__init__('command-failed', f'{os.path.basename(argv[0])} failed: {self.stderr or returncode}')


@dataclass
class Result:
    returncode: int
    stdout: str
    stderr: str


class Runner:
    """Runs commands with a C locale (we parse output). On timeout the child
    is killed but not waited for: a process stuck in uninterruptible I/O on
    a vanished disk would otherwise hang the caller too."""

    def run(self, argv, *, input=None, timeout=120, check=True) -> Result:
        env = dict(os.environ, LC_ALL='C', LANG='C')
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env)
        try:
            out, err = p.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            threading.Thread(target=p.wait, daemon=True).start()
            raise OpsError('timeout', f'{os.path.basename(argv[0])} did not finish within {timeout} s')
        r = Result(p.returncode, out, err)
        if check and r.returncode != 0:
            raise CommandError(argv, r.returncode, err)
        return r


class FS:
    """Filesystem access, overridable in tests."""

    exists = staticmethod(os.path.exists)
    isdir = staticmethod(os.path.isdir)

    @staticmethod
    def makedirs(path):
        os.makedirs(path, mode=0o755)

    @staticmethod
    def rmdir(path):
        os.rmdir(path)

    @staticmethod
    def listdir(path):
        try:
            return os.listdir(path)
        except OSError:
            return []

    @staticmethod
    def read_text(path, default=''):
        try:
            with open(path, encoding='utf-8', errors='replace') as f:
                return f.read()
        except OSError:
            return default


def _noop(_fraction, _message):
    pass


class Ops:
    def __init__(self, runner: Runner | None = None, fs: FS | None = None, *, base='/mnt',
                 rundir='/run/systemd-crypt-automountd', proc='/proc', crypttab='/etc/crypttab',
                 device_timeout=15.0):
        self.runner = runner or Runner()
        self.fs = fs or FS()
        self.base = base
        self.rundir = rundir
        self.proc = proc
        self.crypttab = crypttab
        self.device_timeout = device_timeout
        self.lock = threading.RLock()
        self.state: dict[str, dict] = {}
        self._state_file = os.path.join(rundir, 'state.json')
        self._load_state()

    # -- plumbing --------------------------------------------------------------

    def run(self, *argv, **kw) -> Result:
        return self.runner.run(list(argv), **kw)

    def sh(self, *argv, **kw) -> str:
        return self.run(*argv, **kw).stdout

    def _load_state(self):
        try:
            with open(self._state_file) as f:
                self.state = json.load(f)
        except (OSError, ValueError):
            self.state = {}

    def _save(self):
        with self.lock:
            os.makedirs(self.rundir, mode=0o700, exist_ok=True)
            tmp = self._state_file + '.tmp'
            with open(tmp, 'w') as f:
                json.dump(self.state, f, indent=1)
            os.replace(tmp, self._state_file)

    def _settle(self):
        self.run('udevadm', 'settle', '--timeout=10', check=False, timeout=15)

    def _wait_device(self, path):
        self._settle()
        deadline = time.monotonic() + self.device_timeout
        while not self.fs.exists(path):
            if time.monotonic() > deadline:
                raise OpsError('no-device', f'{path} did not appear')
            time.sleep(0.1)

    def _devices_present(self, entry) -> bool:
        return all(self.fs.exists(d) for d in entry.get('devices', []))

    def _block_nodes(self, *paths) -> list[dict]:
        return model.parse_lsblk(self.sh('lsblk', '-J', '-b', '-o', LSBLK_COLUMNS, *paths))

    def _taken_names(self) -> set[str]:
        r = self.run('zpool', 'list', '-H', '-o', 'name', check=False)
        taken = set(r.stdout.split()) | {e['name'] for e in self.state.values() if e.get('name')}
        for n in self.fs.listdir(self.base):
            p = os.path.join(self.base, n)
            if not self.fs.isdir(p) or self.fs.listdir(p):
                taken.add(n)
        return taken

    # -- discovery -------------------------------------------------------------

    def scan(self) -> list[dict]:
        nodes = self._block_nodes()
        pools = model.parse_zpool_import(self.run('zpool', 'import', check=False, timeout=60).stdout)
        crypttab = model.parse_crypttab_uuids(self.fs.read_text(self.crypttab))
        drives: dict[str, dict] = {}

        for p in pools:
            members = [n for n in nodes if n.get('fstype') == 'zfs_member' and n.get('uuid') == p.guid]
            drives[f'zfs:{p.guid}'] = {
                'id': f'zfs:{p.guid}', 'kind': 'zfs', 'name': p.name, 'state': p.state,
                'complete': p.complete, 'missing': p.missing, 'needs_force': p.needs_force,
                'hostname': p.hostname, 'status': 'available',
                'disks': _unique_disks(members),
                'removable': any(model.removable(n) for n in members),
            }
        for n in model.luks_candidates(nodes, crypttab):
            cid = f'luks:{n["uuid"]}'
            drives[cid] = {
                'id': cid, 'kind': 'luks', 'name': n.get('label') or n.get('partlabel') or n['name'],
                'state': 'LOCKED', 'complete': True, 'missing': [], 'needs_force': False,
                'hostname': None, 'status': 'available', 'disks': _unique_disks([n]),
                'removable': True, 'device': n['path'],
            }
        with self.lock:
            for cid, e in self.state.items():
                d = drives.setdefault(cid, {'id': cid, 'kind': e['kind'], 'complete': True,
                                            'missing': [], 'disks': e.get('disks', []), 'removable': True})
                d.update(name=e.get('name'), orig=e.get('orig'), status=e['status'],
                         readonly=e.get('readonly', True), root=e.get('root'),
                         mounts=list(e.get('mounts', [])), present=self._devices_present(e))
        return sorted(drives.values(), key=lambda d: d['id'])

    def removed(self) -> list[str]:
        """Active drives whose disks have gone away."""
        out = []
        with self.lock:
            items = list(self.state.items())
        for cid, e in items:
            if not self._devices_present(e):
                out.append(cid)
            elif e['kind'] == 'zfs':
                r = self.run('zpool', 'list', '-H', '-o', 'health', e['name'], check=False, timeout=10)
                if r.returncode == 0 and r.stdout.strip() in GONE_HEALTH:
                    out.append(cid)
        return out

    # -- ZFS -------------------------------------------------------------------

    def _importable(self, guid) -> model.ImportablePool:
        for p in model.parse_zpool_import(self.run('zpool', 'import', check=False, timeout=60).stdout):
            if p.guid == guid:
                return p
        raise OpsError('not-found', 'The pool is no longer available to import.')

    def _zfs_import(self, cid, readonly, progress) -> dict:
        guid = cid.split(':', 1)[1]
        p = self._importable(guid)
        if not p.complete:
            raise OpsError('incomplete', f'{len(p.missing) or "Some"} of the pool’s devices are missing.')
        taken = self._taken_names()
        members = [n for n in self._block_nodes() if n.get('fstype') == 'zfs_member' and n.get('uuid') == guid]
        want = p.name
        if p.name in taken:
            # A backup of an Ubuntu-on-ZFS machine is usually called rpool,
            # like the host's own pool: import it as rpool-<its hostname>.
            host = p.hostname or (self._label_hostname(members[0]['path']) if members else None)
            if host:
                want = f'{p.name}-{host}'
        name = model.unique_name(want, taken)
        altroot = f'{self.base}/{name}'
        progress(0.05, f'Importing pool {p.name}' + (f' as {name}' if name != p.name else ''))
        entry = {'id': cid, 'kind': 'zfs', 'guid': guid, 'orig': p.name, 'name': name,
                 'altroot': altroot, 'root': altroot, 'readonly': readonly, 'status': 'importing',
                 'devices': [n['path'] for n in members], 'disks': _unique_disks(members),
                 'mappings': [], 'mounts': [], 'dirs': []}
        argv = ['zpool', 'import', '-N', '-R', altroot, '-o', 'cachefile=none']
        if readonly:
            argv += ['-o', 'readonly=on']
        if p.needs_force:
            argv.append('-f')
        with self.lock:
            self.state[cid] = entry
            self._save()
        try:
            # failmode=continue makes I/O on a yanked disk fail instead of
            # suspending the pool, which keeps cleanup from hanging.
            try:
                self.run(*argv, '-o', 'failmode=continue', guid, name, timeout=300)
            except CommandError as e:
                if 'failmode' not in e.stderr:
                    raise
                self.run(*argv, guid, name, timeout=300)
        except Exception:
            with self.lock:
                self.state.pop(cid, None)
                self._save()
            raise
        entry['status'] = 'probed'
        self._save()
        return entry

    def _label_hostname(self, device) -> str | None:
        r = self.run('zdb', '-l', device, check=False, timeout=30)
        return model.label_hostname(r.stdout)

    def _datasets(self, pool) -> list[dict]:
        return model.parse_zfs_list(self.sh('zfs', 'list', '-H', '-p', '-o', ','.join(model.ZFS_COLUMNS),
                                            '-r', '-t', 'filesystem,volume', pool))

    def _bootfs(self, pool) -> str | None:
        v = self.run('zpool', 'get', '-H', '-o', 'value', 'bootfs', pool, check=False).stdout.strip()
        return None if v in ('', '-') else v

    def _zfs_info(self, entry, ds) -> dict:
        envs = model.boot_environments(ds, entry['name'])
        active = model.pick_active_env(envs, self._bootfs(entry['name']))
        locked = model.encryption_roots(ds)
        return {'name': entry['name'], 'orig': entry['orig'],
                'encrypted': any(d.get('encryption') not in (None, 'off') for d in ds),
                'needs_passphrase': bool(locked),
                'keystore': any(d['name'] == f'{entry["name"]}/keystore' and d['type'] == 'volume' for d in ds),
                'environments': [e['name'].rsplit('/', 1)[-1] for e in envs],
                'active_env': active.rsplit('/', 1)[-1] if active else None,
                'datasets': sum(d['type'] == 'filesystem' for d in ds),
                'root': entry['root']}

    def _open_keystore(self, entry, passphrase) -> str:
        vol = f'/dev/zvol/{entry["name"]}/keystore'
        self._wait_device(vol)
        mapname = f'fc-ks-{entry["guid"]}'
        self._cryptsetup_open(vol, mapname, passphrase, readonly=True)
        entry['mappings'].append(mapname)
        self._save()
        kdir = f'{self.rundir}/keystore/{entry["guid"]}'
        if not self.fs.exists(kdir):
            self.fs.makedirs(kdir)
        self.run('mount', '-o', 'ro,noload,nosuid,nodev,noexec', f'/dev/mapper/{mapname}', kdir)
        entry['keystore_dir'] = kdir
        self._save()
        return kdir

    def _close_keystore(self, entry):
        kdir = entry.pop('keystore_dir', None)
        if kdir:
            self.run('umount', kdir, check=False)
            try:
                self.fs.rmdir(kdir)
            except OSError:
                pass
        mapname = f'fc-ks-{entry["guid"]}'
        if mapname in entry['mappings']:
            self.run('cryptsetup', 'close', mapname, check=False)
            entry['mappings'].remove(mapname)
        self._save()

    def _load_keys(self, entry, ds, passphrase, progress):
        locked = model.encryption_roots(ds)
        if not locked:
            return
        kdir = None
        ks = any(d['name'] == f'{entry["name"]}/keystore' and d['type'] == 'volume' for d in ds)
        needs_pp = ks or any(r.get('keyformat') == 'passphrase' or r.get('keylocation') == 'prompt'
                             for r in locked)
        if needs_pp and not passphrase:
            raise OpsError('needs-passphrase', 'This backup is encrypted.')
        try:
            if ks:
                progress(0.2, 'Unlocking the keystore')
                kdir = self._open_keystore(entry, passphrase)
            for r in locked:
                progress(0.3, f'Loading key for {r["name"]}')
                if r.get('keyformat') == 'passphrase' or r.get('keylocation') == 'prompt':
                    try:
                        self.run('zfs', 'load-key', '-L', 'prompt', r['name'], input=passphrase + '\n')
                    except CommandError as e:
                        if 'ncorrect key' in e.stderr:
                            raise OpsError('bad-passphrase', 'Wrong passphrase.') from e
                        raise
                    continue
                loc = model.remap_keylocation(r.get('keylocation'), entry['orig'], kdir)
                if loc:
                    self.run('zfs', 'load-key', '-L', loc, r['name'])
        finally:
            if kdir:
                progress(0.35, 'Closing the keystore')
                self._close_keystore(entry)

    def _ensure_dir(self, entry, target, alt) -> str:
        if self.fs.isdir(target):
            return target
        created, p = [], target
        while not self.fs.exists(p) and p not in ('/', ''):
            created.append(p)
            p = os.path.dirname(p)
        try:
            self.fs.makedirs(target)
        except OSError as e:
            if e.errno not in (errno.EROFS, errno.EACCES, errno.EPERM):
                raise
            # Missing directory inside a read-only parent: mount beside it.
            return self._ensure_dir(entry, alt, alt) if target != alt else _reraise(e)
        entry['dirs'].extend(reversed(created))  # parents first
        return target

    def _mount_plan(self, entry, plan, fstypes, readonly, progress, start=0.4):
        n = max(1, len(plan.mounts))
        for i, (src, target) in enumerate(plan.mounts):
            progress(start + (0.98 - start) * i / n, f'Mounting {src}')
            alt = f'{self.base}/{entry["name"]}@alt/{src.strip("/").replace("/", "_")}'
            target = self._ensure_dir(entry, target, alt)
            fstype = fstypes.get(src)
            opts = model.mount_options(fstype, readonly)
            if fstype == 'zfs':
                self.run('mount', '-t', 'zfs', '-o', f'zfsutil,{opts}', src, target)
            else:
                self.run('mount', '-o', opts, src, target)
            entry['mounts'].append(target)
            self._save()

    def _zfs_unlock(self, cid, passphrase, readonly, envs, progress) -> dict:
        entry = self.state.get(cid)
        if entry and entry['status'] == 'mounted':
            return self._result(entry, [])
        if entry and entry.get('readonly', True) != readonly:
            progress(0.02, 'Re-importing ' + ('read-only' if readonly else 'writable'))
            self._zfs_export(entry, force=False)
            with self.lock:
                self.state.pop(cid, None)
                self._save()
            entry = None
        if not entry:
            entry = self._zfs_import(cid, readonly, progress)
        progress(0.15, 'Reading datasets')
        ds = self._datasets(entry['name'])
        self._load_keys(entry, ds, passphrase, progress)
        ds = self._datasets(entry['name'])
        plan = model.plan_zfs(ds, pool=entry['name'], orig_pool=entry['orig'], altroot=entry['altroot'],
                              base=self.base, bootfs=self._bootfs(entry['name']),
                              extra_envs=tuple(f'{entry["name"]}/ROOT/{e}' for e in envs))
        if not plan.mounts:
            raise OpsError('nothing-to-mount', 'No dataset could be mounted' + (
                f' ({plan.skipped[0][1]})' if plan.skipped else '.'))
        self._mount_plan(entry, plan, {s: 'zfs' for s, _ in plan.mounts}, readonly, progress)
        entry['status'] = 'mounted'
        self._save()
        return self._result(entry, plan.skipped)

    def _zfs_export(self, entry, force):
        argv = ['zpool', 'export'] + (['-f'] if force else []) + [entry['name']]
        try:
            self.run(*argv, timeout=60)
        except CommandError:
            if force:
                raise
            self.run('zpool', 'export', '-f', entry['name'], timeout=60)
        except OpsError as e:
            if e.code == 'timeout':
                raise OpsError('stuck', 'The pool is stuck waiting for its missing disk. Plug the '
                                        'drive back in to let it finish, or restart the computer.') from e
            raise

    # -- LUKS / LVM ------------------------------------------------------------

    def _cryptsetup_open(self, device, mapname, passphrase, readonly):
        argv = ['cryptsetup', 'open'] + (['--readonly'] if readonly else []) + ['--key-file=-', device, mapname]
        try:
            self.run(*argv, input=passphrase, timeout=120)
        except CommandError as e:
            if e.returncode == 2:  # "No key available with this passphrase"
                raise OpsError('bad-passphrase', 'Wrong passphrase.') from e
            raise

    def _luks_unlock(self, cid, passphrase, readonly, progress) -> dict:
        entry = self.state.get(cid)
        if entry and entry['status'] == 'mounted':
            return self._result(entry, [])
        if not passphrase:
            raise OpsError('needs-passphrase', 'This drive is encrypted.')
        uuid = cid.split(':', 1)[1]
        node = next((n for n in self._block_nodes() if n.get('uuid') == uuid
                     and n.get('fstype') == 'crypto_LUKS'), None)
        if node is None:
            raise OpsError('not-found', 'The encrypted volume is no longer present.')
        mapname = f'fc-{uuid[:8]}'
        entry = {'id': cid, 'kind': 'luks', 'uuid': uuid, 'name': None, 'root': None, 'readonly': readonly,
                 'status': 'unlocking', 'devices': [node['path']], 'disks': _unique_disks([node]),
                 'mappings': [], 'vgs': [], 'lv_dm': [], 'mounts': [], 'dirs': []}
        progress(0.1, 'Unlocking')
        self._cryptsetup_open(node['path'], mapname, passphrase, readonly)
        with self.lock:
            entry['mappings'].append(mapname)
            self.state[cid] = entry
            self._save()
        mapped = f'/dev/mapper/{mapname}'
        self._wait_device(mapped)
        inner = self._block_nodes(mapped)[0]
        vg = None
        if inner.get('fstype') == 'LVM2_member':
            progress(0.25, 'Activating logical volumes')
            vg = self.sh('pvs', '--devices', mapped, '--noheadings', '-o', 'vg_name', mapped).strip()
            lvs = self.sh('lvs', '--devices', mapped, '--noheadings', '-o', 'lv_name', vg).split()
            dm = [model.lvm_aliases('', vg, lv)[1] for lv in lvs]
            # An LV with the same device-mapper name is either the host's own
            # (a real clash) or ours, already activated by LVM's udev-driven
            # autoactivation, which races us as soon as the PV appears.
            if any(self.fs.exists(d) and self._dm_deps(d.rsplit('/', 1)[1]) != {mapname} for d in dm):
                raise OpsError('name-clash', f'The backup’s volume group “{vg}” has the same name as one '
                                             'already active on this computer.')
            entry['vgs'].append([vg, mapped])
            entry['lv_dm'] = [d.rsplit('/', 1)[1] for d in dm]
            self._save()
            self._activate_vg(vg, mapped, entry['lv_dm'], readonly)
            lvname = {model.lvm_aliases('', vg, lv)[1].rsplit('/', 1)[1]: lv for lv in lvs}
            fss = []
            for n in self._block_nodes(mapped):
                if n.get('fstype') not in model.MOUNTABLE_SKIP and not n['has_children']:
                    lv = lvname.get(n['name'])
                    fss.append({**n, 'name': lv or n['name'], 'aliases': model.lvm_aliases(n['path'], vg, lv)})
        elif inner.get('fstype') not in model.MOUNTABLE_SKIP:
            fss = [{**inner, 'name': inner.get('label') or 'data', 'aliases': (inner['path'],)}]
        else:
            raise OpsError('unknown-contents', f'Unrecognised contents: {inner.get("fstype") or "unknown"}.')

        progress(0.4, 'Looking for an operating system')
        root_fs, hostname, fstab = self._find_root(entry, fss)
        name = model.unique_name(hostname or vg or node.get('label') or f'luks-{uuid[:8]}', self._taken_names())
        root = f'{self.base}/{name}'
        entry.update(name=name, root=root)
        self._save()
        if root_fs:
            plan = model.plan_fstab(root_fs, fstab, fss, root)
        elif len(fss) == 1:
            plan = model.MountPlan([(fss[0]['path'], root)], [], [], None)
        else:
            plan = model.MountPlan([(f['path'], f'{root}/{f["name"]}') for f in fss], [], [], None)
        self._mount_plan(entry, plan, {f['path']: f.get('fstype') for f in fss}, readonly, progress, 0.5)
        entry['status'] = 'mounted'
        self._save()
        return self._result(entry, [])

    def _dm_deps(self, name) -> set[str]:
        """Device names a device-mapper device sits on."""
        r = self.run('dmsetup', 'deps', '-o', 'devname', name, check=False, timeout=10)
        return set(re.findall(r'\(([^)]+)\)', r.stdout)) if r.returncode == 0 else set()

    def _dm_readonly(self, name) -> bool:
        r = self.run('dmsetup', 'info', '-c', '--noheadings', '-o', 'attr', name, check=False, timeout=10)
        return r.returncode == 0 and r.stdout.strip()[3:4] == 'r'

    def _activate_vg(self, vg, mapped, lv_dm, readonly, attempts=3):
        """Activate the backup's VG, read-only if asked, and make sure it is.

        LVM's event autoactivation (``lvm-activate-VG.service``, started from
        udev when the PV appears) activates every LV read-write, and it may run
        before, during or after our own ``vgchange``. Activating an already
        active LV changes nothing, so: deactivate, activate on our terms, check
        each LV's table, and repeat if autoactivation slipped in between.
        """
        argv = ['vgchange', '-ay', '--devices', mapped]
        if readonly:
            argv += ['--config', f'activation {{ read_only_volume_list = [ "{vg}" ] }}']
        self._settle()
        for attempt in range(attempts):
            self.run('vgchange', '-an', '--devices', mapped, vg, check=False, timeout=60)
            self.run(*argv, vg, timeout=60)
            self._settle()
            if not readonly or all(self._dm_readonly(n) for n in lv_dm if self.fs.exists(f'/dev/mapper/{n}')):
                return
            time.sleep(0.5 * (attempt + 1))
        raise OpsError('not-readonly', f'Couldn’t activate the logical volumes of “{vg}” read-only.')

    def _find_root(self, entry, fss):
        """Mount each filesystem briefly to find the one holding an OS root."""
        probe = f'{self.rundir}/probe/{entry["id"].split(":", 1)[1][:8]}'
        if not self.fs.exists(probe):
            self.fs.makedirs(probe)
        try:
            for fs in sorted(fss, key=lambda f: 'root' not in (f.get('name') or '')):
                r = self.run('mount', '-o', model.mount_options(fs.get('fstype'), True), fs['path'], probe,
                             check=False)
                if r.returncode != 0:
                    continue
                try:
                    if self.fs.exists(f'{probe}/etc/os-release') or self.fs.exists(f'{probe}/etc/fstab'):
                        host = self.fs.read_text(f'{probe}/etc/hostname').strip().split('\n')[0] or None
                        return fs, host, model.parse_fstab(self.fs.read_text(f'{probe}/etc/fstab'))
                finally:
                    self.run('umount', probe, check=False)
        finally:
            try:
                self.fs.rmdir(probe)
            except OSError:
                pass
        return None, None, []

    # -- public jobs -----------------------------------------------------------

    def inspect(self, cid, progress=_noop) -> dict:
        kind = cid.split(':', 1)[0]
        if kind == 'luks':
            return {'encrypted': True, 'needs_passphrase': cid not in self.state, 'environments': []}
        entry = self.state.get(cid) or self._zfs_import(cid, True, progress)
        progress(0.6, 'Reading datasets')
        return self._zfs_info(entry, self._datasets(entry['name']))

    def unlock(self, cid, passphrase='', *, readonly=True, envs=(), progress=_noop) -> dict:
        kind = cid.split(':', 1)[0]
        if kind == 'zfs':
            return self._zfs_unlock(cid, passphrase, readonly, envs, progress)
        if kind == 'luks':
            try:
                return self._luks_unlock(cid, passphrase, readonly, progress)
            except OpsError as e:
                if e.code != 'bad-passphrase' and cid in self.state:
                    try:
                        self.eject(cid, kill=False)  # don't leave a half-open container behind
                    except OpsError as cleanup:
                        # Report what went wrong first, not the failed cleanup.
                        raise OpsError(e.code, f'{e}\n\nCleaning up also failed: {cleanup}') from e
                raise
        raise OpsError('not-found', f'Unknown drive {cid}')

    def release(self, cid, progress=_noop):
        """Undo an inspection import that the user declined to unlock."""
        entry = self.state.get(cid)
        if entry and entry['status'] != 'mounted':
            self.eject(cid, kill=False, progress=progress)

    def users(self, cid) -> list[dict]:
        entry = self.state.get(cid)
        return find_users(entry.get('mounts', []), self.proc) if entry else []

    def eject(self, cid, kill=False, progress=_noop) -> dict:
        entry = self.state.get(cid)
        if entry is None:
            raise OpsError('not-found', 'That drive isn’t mounted.')
        gone = not self._devices_present(entry)
        users = find_users(entry['mounts'], self.proc)
        if users:
            if not kill:
                raise OpsError('busy', f'{len(users)} process{"es" * (len(users) != 1)} still using it.')
            progress(0.05, f'Stopping {len(users)} process{"es" * (len(users) != 1)}')
            terminate([u['pid'] for u in users])
        mounts = list(entry['mounts'])
        for i, target in enumerate(reversed(mounts)):
            progress(0.15 + 0.5 * i / max(1, len(mounts)), f'Unmounting {target}')
            r = self.run('umount', target, check=False, timeout=30)
            if r.returncode != 0 and (kill or gone):
                r = self.run('umount', '-l', target, check=False, timeout=30)
            if r.returncode != 0 and 'not mounted' not in r.stderr:
                raise OpsError('busy', f'Couldn’t unmount {target}: {r.stderr.strip()}')
            entry['mounts'].remove(target)
            self._save()
        if entry.get('keystore_dir') or any(m.startswith('fc-ks-') for m in entry.get('mappings', [])):
            self._close_keystore(entry)
        if entry['kind'] == 'zfs':
            progress(0.7, f'Exporting pool {entry["name"]}')
            self._zfs_export(entry, force=gone)
        for vg, dev in entry.get('vgs', []):
            progress(0.75, f'Deactivating {vg}')
            r = self.run('vgchange', '-an', '--devices', dev, vg, check=False, timeout=60)
            if r.returncode != 0:
                for dm in entry.get('lv_dm', []):
                    self.run('dmsetup', 'remove', '--force', dm, check=False)
        entry['vgs'] = []
        for m in reversed(entry.get('mappings', [])):
            progress(0.85, f'Closing {m}')
            r = self.run('cryptsetup', 'close', m, check=False, timeout=60)
            if r.returncode != 0:
                r = self.run('dmsetup', 'remove', '--force', m, check=False, timeout=60)
                if r.returncode != 0:
                    raise OpsError('busy', f'Couldn’t close {m}: {r.stderr.strip()}')
        entry['mappings'] = []
        for d in reversed(entry.get('dirs', [])):
            try:
                self.fs.rmdir(d)
            except OSError:
                pass
        with self.lock:
            self.state.pop(cid, None)
            self._save()
        progress(1.0, 'Done')
        return {'id': cid, 'name': entry.get('name'), 'gone': gone}

    def _result(self, entry, skipped) -> dict:
        return {'id': entry['id'], 'name': entry['name'], 'root': entry['root'],
                'mounts': entry['mounts'], 'readonly': entry['readonly'],
                'skipped': [list(s) for s in skipped]}


def _reraise(e):
    raise e


def _unique_disks(nodes) -> list[dict]:
    seen, out = set(), []
    for n in nodes:
        d = model.disk_info(n)
        if d['path'] not in seen:
            seen.add(d['path'])
            out.append(d)
    return out


# -- processes -----------------------------------------------------------------

def find_users(prefixes, proc='/proc') -> list[dict]:
    """Processes with a cwd, root, executable, open file or mapping under any
    of *prefixes*."""
    prefixes = [p.rstrip('/') for p in prefixes if p]
    if not prefixes:
        return []

    def hit(t):
        t = t.removesuffix(' (deleted)')
        return any(t == p or t.startswith(p + '/') for p in prefixes)

    me, out = os.getpid(), []
    for pid in os.listdir(proc):
        if not pid.isdigit() or int(pid) == me:
            continue
        d, files = f'{proc}/{pid}', set()
        links = [f'{d}/{n}' for n in ('cwd', 'root', 'exe')]
        try:
            links += [f'{d}/fd/{fd}' for fd in os.listdir(f'{d}/fd')]
        except OSError:
            pass
        for link in links:
            try:
                t = os.readlink(link)
            except OSError:
                continue
            if hit(t):
                files.add(t)
        try:
            with open(f'{d}/maps') as f:
                for line in f:
                    parts = line.split(maxsplit=5)
                    if len(parts) == 6 and hit(parts[5].strip()):
                        files.add(parts[5].strip())
        except OSError:
            pass
        if not files:
            continue
        try:
            uid = os.stat(d).st_uid
            comm = FS.read_text(f'{d}/comm').strip()
            cmdline = FS.read_text(f'{d}/cmdline').replace('\0', ' ').strip()
        except OSError:
            continue
        try:
            user = pwd.getpwuid(uid).pw_name
        except KeyError:
            user = str(uid)
        out.append({'pid': int(pid), 'uid': uid, 'user': user, 'comm': comm,
                    'cmdline': cmdline[:300], 'files': sorted(files)[:5]})
    return sorted(out, key=lambda u: u['pid'])


def terminate(pids, grace=3.0):
    def alive(pid):
        try:
            with open(f'/proc/{pid}/stat') as f:
                # A zombie has already let go of its files; only its parent can reap it.
                return f.read().rsplit(')', 1)[1].split()[0] != 'Z'
        except (OSError, IndexError):
            return False

    for sig, wait in ((signal.SIGTERM, grace), (signal.SIGKILL, 2.0)):
        for pid in pids:
            try:
                os.kill(pid, sig)
            except OSError:
                pass
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and any(alive(p) for p in pids):
            time.sleep(0.1)
        pids = [p for p in pids if alive(p)]
        if not pids:
            return
