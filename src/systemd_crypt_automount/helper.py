# SPDX-License-Identifier: GPL-3.0-or-later
"""systemd-crypt-automountd: the root half of the backup-drive mounter.

A small system-bus service (D-Bus activated by systemd) that discovers
importable ZFS pools and closed LUKS containers on removable disks,
imports/unlocks/mounts them on request, and tears them down again. Every
mutating call is authorized with polkit against the *calling* process, so
the user-session agent needs no privileges of its own.

Jobs run in threads and report through ``JobProgress``/``JobFinished``
signals. A udev monitor turns hot-plug events into ``DrivesChanged`` and,
for mounted drives whose disks vanished, ``DriveRemoved``.
"""

from __future__ import annotations

import argparse
import itertools
import json
import logging
import os
import sys
import threading

import gi
from gi.repository import Gio, GLib

from . import api
from .ops import Ops, OpsError

try:
    gi.require_version('GUdev', '1.0')
    from gi.repository import GUdev
except (ImportError, ValueError):  # pragma: no cover
    GUdev = None

log = logging.getLogger('systemd-crypt-automountd')
ERROR_PREFIX = api.BUS_NAME + '.Error.'


class NotAuthorized(Exception):
    pass


class Helper:
    def __init__(self, ops: Ops, bus_type=Gio.BusType.SYSTEM, use_polkit=True, watch_udev=True):
        self.ops = ops
        self.use_polkit = use_polkit
        self.conn: Gio.DBusConnection | None = None
        self.loop = GLib.MainLoop()
        self._busy: set[str] = set()
        self._busy_lock = threading.Lock()
        self._jobs = itertools.count(1)
        self._notified_removed: set[str] = set()
        self._rescan_id = 0
        self._node = Gio.DBusNodeInfo.new_for_xml(api.XML)
        Gio.bus_own_name(bus_type, api.BUS_NAME, Gio.BusNameOwnerFlags.NONE,
                         self._on_bus, None, self._on_name_lost)
        self._udev = None
        if watch_udev and GUdev is not None:
            self._udev = GUdev.Client.new(['block'])
            self._udev.connect('uevent', lambda *_: self.schedule_rescan())

    def run(self):
        self.loop.run()

    # -- bus -------------------------------------------------------------------

    def _on_bus(self, conn, _name):
        self.conn = conn
        conn.register_object(api.OBJECT_PATH, self._node.interfaces[0], self._on_call, None, None)
        log.info('serving %s', api.BUS_NAME)
        # Pick up removals that happened while we weren't running.
        self.schedule_rescan(100)

    def _on_name_lost(self, *_):
        log.error('could not own %s (already running, or bus policy not installed?)', api.BUS_NAME)
        self.loop.quit()

    def _emit(self, signal, params=None):
        if self.conn:
            self.conn.emit_signal(None, api.OBJECT_PATH, api.INTERFACE, signal, params)

    def _on_call(self, _conn, sender, _path, _iface, method, params, invocation):
        # Never block the main loop: polkit may wait for the user to authenticate.
        threading.Thread(target=self._dispatch, args=(sender, method, params.unpack(), invocation),
                         name=f'call-{method}', daemon=True).start()

    def _dispatch(self, sender, method, args, inv):
        try:
            if method == 'GetDrives':
                inv.return_value(GLib.Variant('(s)', (json.dumps(self.ops.scan()),)))
            elif method == 'GetUsers':
                self._authorize(sender, api.ACTION_EJECT)
                inv.return_value(GLib.Variant('(s)', (json.dumps(self.ops.users(args[0])),)))
            elif method == 'Inspect':
                cid, = args
                self._authorize(sender, api.ACTION_MOUNT)
                self._start(inv, cid, lambda p: self.ops.inspect(cid, p))
            elif method == 'Unlock':
                cid, passphrase, opts = args
                readonly = bool(opts.get('readonly', True))
                self._authorize(sender, api.ACTION_MOUNT if readonly else api.ACTION_MOUNT_WRITABLE)
                envs = tuple(opts.get('environments', ()))
                self._start(inv, cid, lambda p: self.ops.unlock(cid, passphrase, readonly=readonly,
                                                                envs=envs, progress=p))
            elif method == 'Release':
                cid, = args
                self._authorize(sender, api.ACTION_MOUNT)
                self._start(inv, cid, lambda p: self.ops.release(cid, p) or {})
            elif method == 'Eject':
                cid, kill = args
                self._authorize(sender, api.ACTION_EJECT)
                if kill:
                    uid = self._caller_uid(sender)
                    if any(u['uid'] != uid for u in self.ops.users(cid)):
                        self._authorize(sender, api.ACTION_KILL_OTHERS)
                self._start(inv, cid, lambda p: self.ops.eject(cid, kill=kill, progress=p))
            else:
                inv.return_dbus_error('org.freedesktop.DBus.Error.UnknownMethod', method)
        except NotAuthorized as e:
            inv.return_dbus_error(ERROR_PREFIX + 'NotAuthorized', str(e))
        except OpsError as e:
            inv.return_dbus_error(ERROR_PREFIX + _camel(e.code), str(e))
        except Exception as e:  # noqa: BLE001
            log.exception('%s failed', method)
            inv.return_dbus_error(ERROR_PREFIX + 'Failed', str(e))

    def _start(self, inv, cid, fn):
        with self._busy_lock:
            if cid in self._busy:
                raise OpsError('in-progress', 'Already working on that drive.')
            self._busy.add(cid)
        job = str(next(self._jobs))

        def progress(fraction, message):
            self._emit('JobProgress', GLib.Variant('(sds)', (job, float(fraction), message)))

        def work():
            ok, code, msg, result = True, '', '', {}
            try:
                result = fn(progress) or {}
            except OpsError as e:
                ok, code, msg = False, e.code, str(e)
            except Exception as e:  # noqa: BLE001
                log.exception('job %s failed', job)
                ok, code, msg = False, 'internal', str(e)
            finally:
                with self._busy_lock:
                    self._busy.discard(cid)
            self._emit('JobFinished', GLib.Variant('(sbsss)', (job, ok, code, msg, json.dumps(result))))
            self.schedule_rescan(200)

        # Reply first, so the caller knows the job id before any signal for it.
        inv.return_value(GLib.Variant('(s)', (job,)))
        threading.Thread(target=work, name=f'job-{job}', daemon=True).start()

    # -- polkit ----------------------------------------------------------------

    def _authorize(self, sender, action):
        if not self.use_polkit:
            return
        subject = ('system-bus-name', {'name': GLib.Variant('s', sender)})
        res = self.conn.call_sync(
            'org.freedesktop.PolicyKit1', '/org/freedesktop/PolicyKit1/Authority',
            'org.freedesktop.PolicyKit1.Authority', 'CheckAuthorization',
            GLib.Variant('((sa{sv})sa{ss}us)', (subject, action, {}, 1, '')),  # 1 = allow interaction
            GLib.VariantType('((bba{ss}))'), Gio.DBusCallFlags.NONE, 10 * 60 * 1000, None)
        (authorized, _challenge, _details), = res.unpack()
        if not authorized:
            raise NotAuthorized(f'Not authorized for {action}')

    def _caller_uid(self, sender) -> int:
        if not self.use_polkit:
            import os
            return os.getuid()
        res = self.conn.call_sync('org.freedesktop.DBus', '/org/freedesktop/DBus', 'org.freedesktop.DBus',
                                  'GetConnectionUnixUser', GLib.Variant('(s)', (sender,)),
                                  GLib.VariantType('(u)'), Gio.DBusCallFlags.NONE, -1, None)
        return res.unpack()[0]

    # -- hot-plug --------------------------------------------------------------

    def schedule_rescan(self, delay_ms=1500):
        """Coalesce bursts of udev events (our own imports cause many)."""
        def fire():
            self._rescan_id = 0
            threading.Thread(target=self._rescan, name='rescan', daemon=True).start()
            return GLib.SOURCE_REMOVE

        def arm():
            if self._rescan_id:
                GLib.source_remove(self._rescan_id)
            self._rescan_id = GLib.timeout_add(delay_ms, fire)
            return GLib.SOURCE_REMOVE
        GLib.idle_add(arm, priority=GLib.PRIORITY_DEFAULT)

    def _rescan(self):
        try:
            removed = set(self.ops.removed())
        except Exception:  # noqa: BLE001
            log.exception('removal check failed')
            removed = set()
        for cid in removed - self._notified_removed:
            with self._busy_lock:
                if cid in self._busy:
                    continue
            log.warning('%s was removed while in use', cid)
            self._emit('DriveRemoved', GLib.Variant('(s)', (cid,)))
            self._notified_removed.add(cid)
        self._notified_removed &= removed
        self._emit('DrivesChanged')


def _camel(code: str) -> str:
    return ''.join(p.capitalize() for p in code.split('-')) or 'Failed'


def main(argv=None):
    ap = argparse.ArgumentParser(prog='systemd-crypt-automountd')
    ap.add_argument('--session', action='store_true',
                    help='serve on the session bus without polkit (development only)')
    ap.add_argument('--fake', metavar='SCENARIO',
                    help='simulate disks instead of running real commands (implies --session)')
    ap.add_argument('--base', default='/mnt', help='where to mount backups (default /mnt)')
    ap.add_argument('--rundir', help='state directory (default /run/systemd-crypt-automountd; BASE/.run with --fake)')
    ap.add_argument('-v', '--verbose', action='store_true')
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format='%(name)s: %(levelname)s: %(message)s')
    if args.rundir is None:
        args.rundir = os.path.join(args.base, '.run') if args.fake else '/run/systemd-crypt-automountd'
    if args.fake:
        from .fake import FakeSystem
        system = FakeSystem.scenario(args.fake)
        ops = Ops(system.runner, system.fs, base=args.base, rundir=args.rundir, device_timeout=2)
        helper = Helper(ops, Gio.BusType.SESSION, use_polkit=False, watch_udev=False)
        system.on_change = helper.schedule_rescan
        system.serve_controls(helper)
    else:
        session = args.session
        ops = Ops(base=args.base, rundir=args.rundir)
        helper = Helper(ops, Gio.BusType.SESSION if session else Gio.BusType.SYSTEM, use_polkit=not session)
    helper.run()
    return 0


if __name__ == '__main__':
    sys.exit(main())
