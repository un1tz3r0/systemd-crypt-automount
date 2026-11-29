# SPDX-License-Identifier: GPL-3.0-or-later
import os
import subprocess
import time

import pytest

from systemd_crypt_automount import model
from systemd_crypt_automount.fake import FakeSystem
from systemd_crypt_automount.ops import Ops, OpsError

IMPORT_TEXT = """\
   pool: rpool
     id: 1234567890123456789
  state: ONLINE
 status: The pool was last accessed by another system.
 action: The pool can be imported using its name or numeric identifier and
\tthe '-f' flag.
   see: https://openzfs.github.io/openzfs-docs/msg/ZFS-8000-EY
 config:

\trpool                                          ONLINE
\t  mirror-0                                     ONLINE
\t    usb-Samsung_PSSD_T7_S5SX-0:0-part4        ONLINE
\t    usb-Samsung_PSSD_T7_S6TY-0:0-part4        ONLINE
\tlogs
\t  usb-Sandisk_x-part1                         ONLINE

   pool: tank
     id: 99
  state: DEGRADED
 status: One or more devices are missing from the system.
 action: The pool can be imported despite missing or damaged devices.  The
\tfault tolerance of the pool may be compromised if imported.
 config:

\ttank         DEGRADED
\t  raidz1-0    DEGRADED
\t    sdx       ONLINE
\t    sdy       ONLINE
\t    1588337   UNAVAIL
"""


def test_parse_zpool_import():
    rpool, tank = model.parse_zpool_import(IMPORT_TEXT)
    assert (rpool.name, rpool.guid, rpool.state) == ('rpool', '1234567890123456789', 'ONLINE')
    assert rpool.needs_force and rpool.complete
    assert rpool.devices == ['usb-Samsung_PSSD_T7_S5SX-0:0-part4', 'usb-Samsung_PSSD_T7_S6TY-0:0-part4',
                             'usb-Sandisk_x-part1']
    assert tank.state == 'DEGRADED' and not tank.complete and tank.missing == ['1588337']
    assert 'fault tolerance' in tank.action and not tank.needs_force
    assert model.parse_zpool_import('') == []


def test_label_hostname():
    assert model.label_hostname("    name: 'rpool'\n    hostname: 'oldlaptop'\n") == 'oldlaptop'
    assert model.label_hostname("    hostname: ''\n") is None


@pytest.mark.parametrize('mp,expect', [
    ('/', '/mnt/rpool'),
    ('/home/alice', '/mnt/rpool/home/alice'),
    ('/rpool/data', '/mnt/rpool/data'),          # no /mnt/rpool/rpool
    ('/mnt/rpool/var', '/mnt/rpool/var'),        # no /mnt/rpool/mnt/rpool
    ('/rpoolish', '/mnt/rpool/rpoolish'),
])
def test_dedupe_prefix(mp, expect):
    assert model.join('/mnt/rpool', model.dedupe_prefix(mp, 'rpool')) == expect


def _ds(name, mp, canmount='on', creation=1, type='filesystem', **kw):
    return {'name': name, 'type': type, 'mountpoint': mp, 'canmount': canmount, 'creation': str(creation),
            'keystatus': kw.pop('keystatus', 'available'), 'encryption': 'aes-256-gcm',
            'encryptionroot': 'rp', **kw}


def test_plan_zfs_ubuntu_layout():
    alt = '/mnt/rp'
    ds = [
        _ds('rp', alt, 'off'),
        _ds('rp/ROOT', 'none', 'off'),
        _ds('rp/ROOT/ubuntu_a', alt, 'noauto', 100),
        _ds('rp/ROOT/ubuntu_a/var/log', f'{alt}/var/log', 'on', 100),
        _ds('rp/ROOT/ubuntu_b', alt, 'noauto', 200),
        _ds('rp/ROOT/ubuntu_b/var/log', f'{alt}/var/log', 'on', 200),
        _ds('rp/USERDATA/al_a', f'{alt}/home/al', creation=100,
            **{'com.ubuntu.zsys:bootfs-datasets': 'rp/ROOT/ubuntu_a'}),
        _ds('rp/USERDATA/al_b', f'{alt}/home/al', creation=200,
            **{'com.ubuntu.zsys:bootfs-datasets': 'rp/ROOT/ubuntu_b'}),
        _ds('rp/data', f'{alt}/rpool/data'),
        _ds('rp/scratch', f'{alt}/home/al', creation=50),  # collides with the active home
        _ds('rp/old', 'legacy'),
        _ds('rp/locked', f'{alt}/locked', keystatus='unavailable'),
        _ds('rp/keystore', None, None, type='volume'),
    ]
    plan = model.plan_zfs(ds, pool='rp', orig_pool='rpool', altroot=alt, base='/mnt')
    assert plan.active_env == 'rp/ROOT/ubuntu_b'
    assert plan.mounts == [
        ('rp/ROOT/ubuntu_b', '/mnt/rp'),
        ('rp/data', '/mnt/rp/data'),
        ('rp/scratch', '/mnt/rp@alt/rp_scratch'),
        ('rp/old', '/mnt/rp@legacy/rp_old'),
        ('rp/USERDATA/al_b', '/mnt/rp/home/al'),
        ('rp/ROOT/ubuntu_b/var/log', '/mnt/rp/var/log'),
    ]
    reasons = dict(plan.skipped)
    assert reasons['rp/ROOT/ubuntu_a'].startswith('other boot environment')
    assert reasons['rp/USERDATA/al_a'].startswith('other boot environment')
    assert reasons['rp/locked'] == 'encryption key not loaded'

    # Mounting an extra environment puts it beside the main tree.
    plan = model.plan_zfs(ds, pool='rp', orig_pool='rpool', altroot=alt, extra_envs=('rp/ROOT/ubuntu_a',))
    assert ('rp/ROOT/ubuntu_a', '/mnt/rp@ubuntu_a') in plan.mounts
    assert ('rp/USERDATA/al_a', '/mnt/rp@ubuntu_a/home/al') in plan.mounts
    # bootfs wins over recency.
    assert model.plan_zfs(ds, pool='rp', orig_pool='rpool', altroot=alt,
                          bootfs='rp/ROOT/ubuntu_a').active_env == 'rp/ROOT/ubuntu_a'


def test_remap_keylocation_never_uses_host_keystore():
    kd = '/run/systemd-crypt-automountd/keystore/123'
    assert model.remap_keylocation('file:///run/keystore/rpool/system.key', 'rpool', kd) == f'file://{kd}/system.key'
    assert model.remap_keylocation('file:///run/keystore/other/system.key', 'rpool', kd) == f'file://{kd}/system.key'
    assert model.remap_keylocation('file:///etc/zfs/k.key', 'rpool', kd) == f'file://{kd}/k.key'
    assert model.remap_keylocation('file:///run/keystore/rpool/system.key', 'rpool', None) is None
    assert model.remap_keylocation('prompt', 'rpool', kd) is None


def test_fstab_plan_and_options():
    fstab = model.parse_fstab('# c\nUUID=r / ext4 errors=remount-ro 0 1\n/dev/mapper/vg-home /home ext4 d 0 2\n'
                              'LABEL=boot /boot ext2 d 0 2\n/dev/mapper/vg-swap none swap sw 0 0\n')
    fss = [{'path': '/dev/dm-1', 'uuid': 'r', 'name': 'root', 'aliases': ()},
           {'path': '/dev/dm-2', 'name': 'home', 'aliases': model.lvm_aliases('/dev/dm-2', 'vg', 'home')},
           {'path': '/dev/dm-3', 'name': 'extra', 'aliases': ()}]
    plan = model.plan_fstab(fss[0], fstab, fss, '/mnt/host')
    assert plan.mounts == [('/dev/dm-1', '/mnt/host'), ('/dev/dm-3', '/mnt/host@extra'),
                           ('/dev/dm-2', '/mnt/host/home')]
    assert model.mount_options('ext4', True) == 'ro,nosuid,nodev,noload'
    assert model.mount_options('xfs', False) == 'nosuid,nodev'
    assert model.lvm_aliases('/dev/dm-0', 'ubuntu-vg', 'root')[1] == '/dev/mapper/ubuntu--vg-root'


def test_luks_candidates_skip_zvols_internal_and_crypttab():
    nodes = model.parse_lsblk('{"blockdevices": ['
                              '{"name":"zd0","kname":"zd0","path":"/dev/zd0","fstype":"crypto_LUKS","uuid":"z","hotplug":false,"rm":false},'
                              '{"name":"nvme0n1","kname":"nvme0n1","path":"/dev/nvme0n1","hotplug":false,"rm":false,"children":['
                              '{"name":"p3","kname":"p3","path":"/dev/p3","fstype":"crypto_LUKS","uuid":"int","hotplug":false,"rm":false}]},'
                              '{"name":"sdb","kname":"sdb","path":"/dev/sdb","tran":"usb","hotplug":true,"rm":false,"children":['
                              '{"name":"sdb1","kname":"sdb1","path":"/dev/sdb1","fstype":"crypto_LUKS","uuid":"usb1","hotplug":true,"rm":false},'
                              '{"name":"sdb2","kname":"sdb2","path":"/dev/sdb2","fstype":"crypto_LUKS","uuid":"tab","hotplug":true,"rm":false}]}]}')
    tab = model.parse_crypttab_uuids('sdb2_crypt UUID=tab none luks\n# x UUID=usb1\n')
    assert [n['uuid'] for n in model.luks_candidates(nodes, tab)] == ['usb1']


# -- full sequences against the fake system -------------------------------------

@pytest.fixture
def env(tmp_path):
    system = FakeSystem.scenario('all')
    ops = Ops(system.runner, system.fs, base=str(tmp_path / 'mnt'), rundir=str(tmp_path / 'run'),
              device_timeout=0.5)
    os.makedirs(ops.base)
    return system, ops


def test_scan_lists_both_backups(env):
    system, ops = env
    drives = {d['id']: d for d in ops.scan()}
    z = drives['zfs:1234567890123456789']
    assert z['name'] == 'rpool' and z['complete'] and z['needs_force']
    assert z['disks'][0]['model'] == 'Samsung Portable SSD T7' and z['removable']
    assert drives['luks:cafe0000-1111-2222-3333-444455556666']['kind'] == 'luks'


def test_zfs_unlock_and_eject(env):
    system, ops = env
    cid = 'zfs:1234567890123456789'
    info = ops.inspect(cid)
    # The host already has an rpool, so the backup is renamed after its host.
    assert info['name'] == 'rpool-oldlaptop' and info['needs_passphrase'] and info['keystore']
    assert info['environments'] == ['ubuntu_old111', 'ubuntu_new222'] and info['active_env'] == 'ubuntu_new222'
    imp = next(c for c in system.runner.log if c[:2] == ['zpool', 'import'] and len(c) > 2)
    assert {'-N', '-f', 'readonly=on', 'cachefile=none', 'failmode=continue'} <= set(imp)
    assert imp[-2:] == ['1234567890123456789', 'rpool-oldlaptop']

    with pytest.raises(OpsError) as e:
        ops.unlock(cid, 'wrong')
    assert e.value.code == 'bad-passphrase'
    assert not system.mappings  # nothing left open after a wrong passphrase

    steps = []
    res = ops.unlock(cid, 'hunter2', progress=lambda f, m: steps.append((f, m)))
    root = f'{ops.base}/rpool-oldlaptop'
    assert res['root'] == root
    assert set(system.mounts) == {root, f'{root}/var/log', f'{root}/home/alice', f'{root}/root', f'{root}/data'}
    assert system.mounts[f'{root}/home/alice'] == 'rpool-oldlaptop/USERDATA/alice_bbb'
    assert system.mounts[root] == 'rpool-oldlaptop/ROOT/ubuntu_new222'
    # The key came from the backup's own keystore, which was closed again.
    lk = next(c for c in system.runner.log if c[:2] == ['zfs', 'load-key'])
    assert lk[3].startswith(f'file://{ops.rundir}/keystore/') and not lk[3].startswith('file:///run/keystore/')
    assert not system.mappings
    assert all(0 <= f <= 1 for f, _ in steps) and steps == sorted(steps, key=lambda s: s[0])
    assert all('ro' in c[c.index('-o') + 1].split(',') for c in system.runner.log if c[0] == 'mount')

    # A process working inside the backup blocks a plain eject...
    p = subprocess.Popen(['sleep', '30'], cwd=f'{root}/home/alice')
    try:
        time.sleep(0.1)
        assert [u['pid'] for u in ops.users(cid)] == [p.pid]
        with pytest.raises(OpsError) as e:
            ops.eject(cid)
        assert e.value.code == 'busy' and system.mounts
        # ...and is stopped when asked to.
        ops.eject(cid, kill=True)
        assert p.wait(timeout=5) != 0
    finally:
        p.kill()
    assert not system.mounts and not ops.state
    assert system.pools['1234567890123456789']['imported'] is None
    assert os.listdir(ops.base) == []


def test_zfs_release_after_inspect(env):
    system, ops = env
    cid = 'zfs:1234567890123456789'
    ops.inspect(cid)
    ops.release(cid)
    assert system.pools['1234567890123456789']['imported'] is None and not ops.state


def test_luks_lvm_root_follows_fstab(env):
    system, ops = env
    cid = 'luks:cafe0000-1111-2222-3333-444455556666'
    with pytest.raises(OpsError) as e:
        ops.unlock(cid, 'nope')
    assert e.value.code == 'bad-passphrase' and not ops.state
    res = ops.unlock(cid, 'hunter2')
    root = f'{ops.base}/olddesktop'
    assert res['root'] == root
    assert system.mounts == {root: '/dev/mapper/vgubuntu-root', f'{root}/home': '/dev/mapper/vgubuntu-home'}
    act = next(c for c in system.runner.log if c[:2] == ['vgchange', '-ay'])
    assert 'read_only_volume_list' in ' '.join(act) and '--devices' in act
    ops.eject(cid)
    assert not system.mounts and not system.mappings and not ops.state
    assert '/dev/mapper/vgubuntu-root' not in system.devices


def test_luks_lvm_takes_over_autoactivated_vg(env):
    # LVM's udev autoactivation activates the backup's LVs read-write the
    # moment the LUKS container opens; they must not be mistaken for a clash
    # and must end up read-only.
    system, ops = env
    system.lvm_autoactivate = True
    cid = 'luks:cafe0000-1111-2222-3333-444455556666'
    res = ops.unlock(cid, 'hunter2')
    assert res['root'] == f'{ops.base}/olddesktop'
    assert system.dm_ro == {'vgubuntu-root': True, 'vgubuntu-home': True, 'vgubuntu-swap_1': True}
    ops.eject(cid)
    assert not system.mappings and not system.dm_ro and not ops.state


def test_luks_lvm_real_name_clash_cleans_up(env):
    system, ops = env
    system.devices.add('/dev/mapper/vgubuntu-root')  # the host's own vgubuntu
    system.foreign_dm.add('vgubuntu-root')
    cid = 'luks:cafe0000-1111-2222-3333-444455556666'
    with pytest.raises(OpsError) as e:
        ops.unlock(cid, 'hunter2')
    assert e.value.code == 'name-clash'
    assert not system.mappings and not ops.state
    assert not any(c[0] == 'vgchange' or c[:2] == ['dmsetup', 'remove'] for c in system.runner.log)
    assert '/dev/mapper/vgubuntu-root' in system.devices  # host's LV untouched


def test_surprise_removal_cleanup(env):
    system, ops = env
    cid = 'zfs:1234567890123456789'
    ops.unlock(cid, 'hunter2')
    assert ops.removed() == []
    system.unplug()
    assert ops.removed() == [cid]
    ops.eject(cid, kill=True)
    exp = [c for c in system.runner.log if c[:2] == ['zpool', 'export']]
    assert exp[-1][2] == '-f'  # forced, since the disk is gone
    assert not ops.state


def test_state_survives_helper_restart(env, tmp_path):
    system, ops = env
    cid = 'luks:cafe0000-1111-2222-3333-444455556666'
    ops.unlock(cid, 'hunter2')
    again = Ops(system.runner, system.fs, base=ops.base, rundir=ops.rundir)
    assert again.scan() and again.state[cid]['status'] == 'mounted'
    again.eject(cid)
    assert not system.mounts
