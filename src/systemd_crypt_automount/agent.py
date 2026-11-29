# SPDX-License-Identifier: GPL-3.0-or-later
"""systemd-crypt-automount: the user-session half of the backup-drive mounter.

Runs in the background from login. When the root helper reports a complete
backup pool or a closed LUKS container on a removable disk, it asks for the
passphrase (or uses a remembered one), shows progress while the helper
unlocks and mounts it read-only under /mnt, and offers to open or scan the
result. When a mounted drive is unplugged, it asks whether to stop the
processes still using it and cleans up.
"""

from __future__ import annotations

import json
import os
import sys

import gi

gi.require_version('Gtk', '4.0')
gi.require_version('Adw', '1')
from gi.repository import Adw, Gio, GLib, GObject, Gtk  # noqa: E402

from . import api  # noqa: E402
from .secrets import DURATIONS, PassphraseStore  # noqa: E402

APP_ID = 'io.github.un1tz3r0.SystemdCryptAutomount'
# Optional integration: offer to open mounted backups in Funnelcake, if installed.
FUNNELCAKE_ID = 'io.github.un1tz3r0.Funnelcake'
SETTINGS_ID = APP_ID
G_MAXINT = 2 ** 31 - 1


def _human_size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return ''
    for unit in ('B', 'kB', 'MB', 'GB', 'TB'):
        if n < 1000:
            return f'{n:.0f} {unit}' if unit == 'B' else f'{n:.1f} {unit}'
        n /= 1000
    return f'{n:.1f} PB'


def describe(d: dict) -> str:
    kind = {'zfs': 'ZFS pool', 'luks': 'Encrypted volume'}.get(d.get('kind'), 'Drive')
    disks = d.get('disks') or []
    where = ', '.join(filter(None, (f'{x.get("model") or x.get("path")} ({_human_size(x.get("size"))})'
                                    for x in disks)))
    return f'{kind} on {where}' if where else kind


# -- helper client ---------------------------------------------------------------

class HelperError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def _error_from_glib(e: GLib.Error) -> HelperError:
    remote = Gio.DBusError.get_remote_error(e) or ''
    Gio.DBusError.strip_remote_error(e)
    if remote.startswith(api.BUS_NAME + '.Error.'):
        name = remote.rsplit('.', 1)[1]
        code = ''.join('-' + c.lower() if c.isupper() else c for c in name).lstrip('-')
        return HelperError(code, e.message)
    if remote in ('org.freedesktop.DBus.Error.ServiceUnknown', 'org.freedesktop.DBus.Error.NameHasNoOwner'):
        return HelperError('not-installed', 'The backup-drive helper isn’t installed.')
    return HelperError('dbus', e.message)


class HelperClient(GObject.Object):
    __gsignals__ = {
        'drives-changed': (GObject.SignalFlags.RUN_FIRST, None, ()),
        'drive-removed': (GObject.SignalFlags.RUN_FIRST, None, (str,)),
    }

    def __init__(self, bus_type):
        super().__init__()
        self.proxy = Gio.DBusProxy.new_for_bus_sync(
            bus_type, Gio.DBusProxyFlags.DO_NOT_LOAD_PROPERTIES, None,
            api.BUS_NAME, api.OBJECT_PATH, api.INTERFACE, None)
        self.proxy.connect('g-signal', self._on_signal)
        self._jobs: dict[str, tuple] = {}
        self._early: dict[str, tuple] = {}

    def _on_signal(self, _proxy, _sender, signal, params):
        args = params.unpack()
        if signal == 'DrivesChanged':
            self.emit('drives-changed')
        elif signal == 'DriveRemoved':
            self.emit('drive-removed', args[0])
        elif signal == 'JobProgress':
            job = self._jobs.get(args[0])
            if job and job[0]:
                job[0](args[1], args[2])
        elif signal == 'JobFinished':
            if args[0] in self._jobs:
                self._finish(args[0], args[1:])
            else:
                self._early[args[0]] = args[1:]

    def _finish(self, job, args):
        _progress, done = self._jobs.pop(job)
        ok, code, message, result = args
        done(json.loads(result or '{}') if ok else None, None if ok else HelperError(code, message))

    def call(self, method, params, done):
        def reply(proxy, res):
            try:
                v = proxy.call_finish(res)
            except GLib.Error as e:
                done(None, _error_from_glib(e))
                return
            done(v.unpack()[0], None)
        self.proxy.call(method, params, Gio.DBusCallFlags.ALLOW_INTERACTIVE_AUTHORIZATION, G_MAXINT, None, reply)

    def job(self, method, params, progress, done):
        def started(job, err):
            if err:
                done(None, err)
                return
            self._jobs[job] = (progress, done)
            if job in self._early:
                self._finish(job, self._early.pop(job))
        self.call(method, params, started)

    def drives(self, done):
        self.call('GetDrives', None, lambda r, e: done(json.loads(r) if r else [], e))

    def users(self, cid, done):
        self.call('GetUsers', GLib.Variant('(s)', (cid,)), lambda r, e: done(json.loads(r) if r else [], e))

    def inspect(self, cid, progress, done):
        self.job('Inspect', GLib.Variant('(s)', (cid,)), progress, done)

    def unlock(self, cid, passphrase, readonly, envs, progress, done):
        opts = {'readonly': GLib.Variant('b', readonly), 'environments': GLib.Variant('as', list(envs))}
        self.job('Unlock', GLib.Variant('(ssa{sv})', (cid, passphrase, opts)), progress, done)

    def release(self, cid, done=lambda *_: None):
        self.job('Release', GLib.Variant('(s)', (cid,)), None, done)

    def eject(self, cid, kill, progress, done):
        self.job('Eject', GLib.Variant('(sb)', (cid, kill)), progress, done)


# -- shared widgets ----------------------------------------------------------------

class ProgressPage(Gtk.Box):
    def __init__(self):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=12, valign=Gtk.Align.CENTER,
                         margin_top=24, margin_bottom=24, margin_start=24, margin_end=24)
        self.title = Gtk.Label(css_classes=['title-3'], wrap=True, max_width_chars=36,
                               justify=Gtk.Justification.CENTER)
        self.bar = Gtk.ProgressBar(show_text=False)
        self.message = Gtk.Label(css_classes=['dim-label'], ellipsize=2, max_width_chars=48,
                                 width_chars=48)  # 2 = middle: keep both ends of long paths
        for w in (self.title, self.bar, self.message):
            self.append(w)

    def update(self, fraction, message):
        self.bar.set_fraction(max(0.0, min(1.0, fraction)))
        self.message.set_text(message)


def _users_group(users) -> Adw.PreferencesGroup:
    group = Adw.PreferencesGroup(title='Still Using It')
    for u in users[:12]:
        row = Adw.ActionRow(title=GLib.markup_escape_text(f'{u["comm"]} ({u["pid"]})'),
                            subtitle=GLib.markup_escape_text(
                                f'{u["user"]} · {(u.get("files") or [""])[0]}'),
                            subtitle_lines=1)
        row.add_prefix(Gtk.Image(icon_name='application-x-executable-symbolic'))
        group.add(row)
    if len(users) > 12:
        group.add(Adw.ActionRow(title=f'and {len(users) - 12} more'))
    return group


class _Dialog(Adw.Window):
    """A small standalone window. The agent often has no window to parent
    a dialog on, so these are toplevels of their own."""

    def __init__(self, app, title, width=440):
        super().__init__(application=app, title=title, default_width=width, resizable=False,
                         hide_on_close=False)
        self.app = app
        self.stack = Gtk.Stack(transition_type=Gtk.StackTransitionType.CROSSFADE, vhomogeneous=False)
        self.header = Adw.HeaderBar(show_title=False)
        view = Adw.ToolbarView(content=Adw.Clamp(maximum_size=width, child=self.stack))
        view.add_top_bar(self.header)
        self.set_content(view)
        self.progress = ProgressPage()
        self.stack.add_named(self.progress, 'progress')

    def _buttons(self, *buttons):
        box = Gtk.Box(spacing=12, homogeneous=True, margin_top=18)
        for label, css, cb in buttons:
            b = Gtk.Button(label=label, css_classes=['pill'] + ([css] if css else []))
            b.connect('clicked', cb)
            box.append(b)
        return box

    def _page(self, icon, title, body):
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6,
                       margin_top=6, margin_bottom=24, margin_start=24, margin_end=24)
        page.append(Gtk.Image(icon_name=icon, pixel_size=64, margin_bottom=6, css_classes=['dim-label']))
        page.append(Gtk.Label(label=title, css_classes=['title-2'], wrap=True, max_width_chars=30,
                              justify=Gtk.Justification.CENTER))
        if body:
            page.append(Gtk.Label(label=body, wrap=True, justify=Gtk.Justification.CENTER, max_width_chars=48,
                                  wrap_mode=2, css_classes=['dim-label'], margin_bottom=12))  # 2 = word-char
        return page

    def show_done(self, icon, title, body, *buttons):
        page = self._page(icon, title, body)
        page.append(self._buttons(*buttons))
        old = self.stack.get_child_by_name('done')
        if old:
            self.stack.remove(old)
        self.stack.add_named(page, 'done')
        self.stack.set_visible_child_name('done')


# -- unlock ------------------------------------------------------------------------

class UnlockWindow(_Dialog):
    def __init__(self, app, drive: dict, info: dict):
        super().__init__(app, 'Unlock Backup')
        self.drive, self.info = drive, info
        self.cid = drive['id']
        self.finished = False
        name = info.get('name') or drive.get('name')

        form = self._page('drive-harddisk-usb-symbolic' if drive.get('removable') else 'drive-harddisk-symbolic',
                          f'Unlock “{name}”', self._body(drive, info))
        group = Adw.PreferencesGroup()
        self.entry = Adw.PasswordEntryRow(title='Passphrase')
        self.entry.connect('entry-activated', self._on_unlock)
        group.add(self.entry)
        self.remember = Adw.ComboRow(title='Remember Passphrase',
                                     model=Gtk.StringList.new([label for _k, label, _s in DURATIONS]))
        group.add(self.remember)
        self.readonly = Adw.SwitchRow(title='Read-Only', active=True,
                                      subtitle='Nothing on the backup can be changed')
        group.add(self.readonly)
        others = [e for e in info.get('environments', []) if e != info.get('active_env')]
        self.env_checks = []
        if others:
            exp = Adw.ExpanderRow(title='Other Boot Environments',
                                  subtitle=f'Mounted beside the main tree as {name}@ENV')
            for e in others:
                row = Adw.SwitchRow(title=e)
                exp.add_row(row)
                self.env_checks.append((e, row))
            group.add(exp)
        form.append(group)
        self.error = Gtk.Label(css_classes=['error'], wrap=True, visible=False, margin_top=6)
        form.append(self.error)
        form.append(self._buttons(('Not Now', None, self._on_cancel), ('Unlock', 'suggested-action', self._on_unlock)))
        self.stack.add_named(form, 'form')
        self.stack.set_visible_child_name('form')
        self.connect('close-request', self._on_close)
        if not info.get('needs_passphrase', True):
            self.entry.set_visible(False)
            self.remember.set_visible(False)

    @staticmethod
    def _body(drive, info):
        parts = [describe(drive) + '.']
        if info.get('orig') and info.get('name') and info['orig'] != info['name']:
            parts.append(f'Its pool is called “{info["orig"]}”, like one already in use here, '
                         f'so it will be imported as “{info["name"]}”.')
        if info.get('active_env'):
            n = len(info.get('environments', []))
            parts.append(f'Mounts boot environment {info["active_env"]}' +
                         (f' (of {n})' if n > 1 else '') + f' at {info.get("root")}.')
        elif info.get('root'):
            parts.append(f'Mounts at {info["root"]}.')
        return ' '.join(parts)

    def _on_unlock(self, *_):
        pp = self.entry.get_text()
        if self.entry.get_visible() and not pp:
            self.entry.grab_focus()
            return
        envs = [e for e, row in self.env_checks if row.get_active()]
        self.progress.title.set_text(f'Unlocking “{self.info.get("name") or self.drive.get("name")}”')
        self.progress.update(0, 'Starting')
        self.stack.set_visible_child_name('progress')
        duration = DURATIONS[self.remember.get_selected()][0]
        self.app.unlock(self.drive, pp, self.readonly.get_active(), envs, self.progress.update,
                        lambda res, err: self._on_done(res, err, pp, duration))

    def _on_done(self, res, err, pp, duration):
        if err and err.code == 'bad-passphrase':
            self.stack.set_visible_child_name('form')
            self.error.set_text('Wrong passphrase. Try again.')
            self.error.set_visible(True)
            self.entry.set_text('')
            self.entry.add_css_class('error')
            self.entry.grab_focus()
            return
        self.finished = True
        if err:
            self.show_done('dialog-error-symbolic', 'Couldn’t Mount the Backup', str(err),
                           ('Close', None, lambda *_: self.close()))
            return
        if pp:
            self.app.store.store(self.cid, self.info.get('name') or self.drive.get('name'), pp, duration)
        self.show_mounted(res)

    def show_mounted(self, res):
        root = res.get('root')
        skipped = res.get('skipped') or []
        body = f'{len(res.get("mounts", []))} filesystems at {root}' + (', read-only.' if res.get('readonly') else '.')
        envs = sum(r.startswith('other boot environment') for _d, r in skipped)
        if envs:
            body += f' {envs} from other boot environments were left out.'
        if len(skipped) > envs:
            body += f' {len(skipped) - envs} couldn’t be mounted ({skipped[-1][1]}).'
        buttons = [('Open Folder', None, lambda *_: (self.app.open_folder(root), self.close()))]
        if funnelcake_installed():
            buttons.append(('Scan with Funnelcake', 'suggested-action',
                            lambda *_: (self.app.scan_with_funnelcake(root), self.close())))
        self.show_done('emblem-ok-symbolic', 'Backup Mounted', body, *buttons)

    def _on_cancel(self, *_):
        self.close()

    def _on_close(self, *_):
        if not self.finished:
            self.app.decline(self.cid)
        return False


# -- removal / eject -----------------------------------------------------------------

class EjectWindow(_Dialog):
    """Asks before stopping processes, then shows teardown progress.

    *removed*: the disk is already gone (surprise unplug) rather than the user
    asking to eject it."""

    def __init__(self, app, drive: dict, users: list, removed: bool):
        super().__init__(app, 'Drive Removed' if removed else 'Eject Backup', width=480)
        self.drive = drive
        name = drive.get('name') or drive['id']
        if removed:
            title = f'“{name}” Was Unplugged'
            body = ('Its filesystems are still attached. Plug it back in to carry on, or clean up now: '
                    'unmount everything and close its encryption.')
        else:
            title = f'“{name}” Is in Use'
            body = 'Programs still have files open on it. Stop them to eject the drive.'
        page = self._page('drive-harddisk-usb-symbolic', title, body)
        self.kill = Adw.SwitchRow(title='Stop Programs Using It', active=bool(users),
                                  subtitle='Unsaved work in them will be lost')
        if users:
            page.append(_users_group(users))
            g = Adw.PreferencesGroup(margin_top=12)
            g.add(self.kill)
            page.append(g)
        if removed:
            buttons = (('Wait for It', None, lambda *_: self.close()),
                       ('Clean Up', 'destructive-action', self._on_eject))
        else:
            self.kill.set_active(True)
            self.kill.set_visible(False)
            buttons = (('Cancel', None, lambda *_: self.close()),
                       ('Stop Programs and Eject', 'destructive-action', self._on_eject))
        page.append(self._buttons(*buttons))
        self.stack.add_named(page, 'ask')
        self.stack.set_visible_child_name('ask')

    def _on_eject(self, *_):
        self.progress.title.set_text(f'Ejecting “{self.drive.get("name")}”')
        self.progress.update(0, 'Starting')
        self.stack.set_visible_child_name('progress')
        self.app.eject(self.drive, self.kill.get_active(), self.progress.update, self._on_done)

    def _on_done(self, res, err):
        if err:
            self.show_done('dialog-error-symbolic', 'Couldn’t Finish Cleaning Up', str(err),
                           ('Close', None, lambda *_: self.close()))
        else:
            self.show_done('emblem-ok-symbolic', 'Safe to Unplug' if not res.get('gone') else 'Cleaned Up',
                           f'Everything from “{self.drive.get("name")}” has been unmounted and closed.',
                           ('Close', 'suggested-action', lambda *_: self.close()))


# -- drives window -----------------------------------------------------------------

class DrivesWindow(Adw.ApplicationWindow):
    def __init__(self, app):
        super().__init__(application=app, title='Backup Drives', default_width=620, default_height=560)
        self.app = app
        self.toasts = Adw.ToastOverlay()
        header = Adw.HeaderBar()
        refresh = Gtk.Button(icon_name='view-refresh-symbolic', tooltip_text='Rescan')
        refresh.connect('clicked', lambda *_: app.refresh())
        header.pack_start(refresh)

        self.page = Adw.PreferencesPage()
        self.mounted = Adw.PreferencesGroup(title='Mounted')
        self.available = Adw.PreferencesGroup(title='Available')
        self.page.add(self.mounted)
        self.page.add(self.available)
        settings = Adw.PreferencesGroup(title='Settings')
        auto = Adw.SwitchRow(title='Ask When Drives Are Plugged In',
                             subtitle='Unencrypted backups are mounted read-only without asking')
        app.settings.bind('auto-prompt', auto, 'active', Gio.SettingsBindFlags.DEFAULT)
        login = Adw.SwitchRow(title='Start at Login')
        app.settings.bind('autostart', login, 'active', Gio.SettingsBindFlags.DEFAULT)
        settings.add(auto)
        settings.add(login)
        self.page.add(settings)

        self.empty = Adw.StatusPage(icon_name='drive-harddisk-usb-symbolic', title='No Backup Drives',
                                    description='Plug in a drive holding an old system: a ZFS pool, '
                                                'or an encrypted (LUKS) volume.')
        self.missing = Adw.StatusPage(icon_name='dialog-warning-symbolic', title='Helper Not Installed',
                                      description='Mounting needs the system helper. From the source tree, run\n'
                                                  '<tt>sudo tools/install-helper.sh</tt>')
        self.stack = Gtk.Stack()
        self.stack.add_named(self.page, 'list')
        self.stack.add_named(self.empty, 'empty')
        self.stack.add_named(self.missing, 'missing')
        self.toasts.set_child(self.stack)
        view = Adw.ToolbarView(content=self.toasts)
        view.add_top_bar(header)
        self.set_content(view)
        self._rows = []

    def update(self, drives, err):
        for group, row in self._rows:
            group.remove(row)
        self._rows = []
        if err:
            self.stack.set_visible_child_name('missing' if err.code == 'not-installed' else 'empty')
            if err.code != 'not-installed':
                self.empty.set_description(str(err))
            return
        mounted = [d for d in drives if d.get('status') == 'mounted']
        avail = [d for d in drives if d.get('status') != 'mounted']
        self.mounted.set_visible(bool(mounted))
        self.available.set_visible(bool(avail))
        self.stack.set_visible_child_name('list' if drives else 'empty')
        for d in mounted:
            self._add(self.mounted, d, mounted=True)
        for d in avail:
            self._add(self.available, d, mounted=False)

    def _add(self, group, d, mounted):
        sub = [describe(d)]
        if mounted:
            sub.append(d.get('root') or '')
            if d.get('readonly'):
                sub.append('read-only')
            if d.get('present') is False:
                sub.append('unplugged')
        elif not d.get('complete'):
            sub.append(f'{len(d.get("missing") or [])} device(s) missing')
        row = Adw.ActionRow(title=GLib.markup_escape_text(d.get('name') or d['id']),
                            subtitle=GLib.markup_escape_text(' · '.join(filter(None, sub))), subtitle_lines=2)
        row.add_prefix(Gtk.Image(icon_name='drive-harddisk-usb-symbolic' if d.get('removable')
                                 else 'drive-harddisk-symbolic'))

        def button(icon, tip, cb, css=None):
            b = Gtk.Button(icon_name=icon, tooltip_text=tip, valign=Gtk.Align.CENTER,
                           css_classes=['flat'] + ([css] if css else []))
            b.connect('clicked', lambda *_: cb(d))
            row.add_suffix(b)

        if mounted:
            button('folder-open-symbolic', 'Open Folder', lambda d: self.app.open_folder(d.get('root')))
            if funnelcake_installed():
                button('system-search-symbolic', 'Scan with Funnelcake',
                       lambda d: self.app.scan_with_funnelcake(d.get('root')))
            button('media-eject-symbolic', 'Eject', self.app.request_eject)
        elif d.get('complete'):
            b = Gtk.Button(label='Unlock' if d['kind'] == 'luks' else 'Mount', valign=Gtk.Align.CENTER)
            b.connect('clicked', lambda *_: self.app.offer(d, manual=True))
            row.add_suffix(b)
        group.add(row)
        self._rows.append((group, row))


# -- application ---------------------------------------------------------------------

class MounterApplication(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        self.add_main_option('background', 0, GLib.OptionFlags.NONE, GLib.OptionArg.NONE,
                             'Start without opening a window (used at login)', None)
        self._background = False
        self.drives: dict[str, dict] = {}
        self._handled: set[str] = set()     # auto-offered while present
        self._dialogs: dict[str, Gtk.Window] = {}
        self._removed_shown: set[str] = set()
        self.window: DrivesWindow | None = None
        self._refreshing = False

    def do_handle_local_options(self, options):
        self._background = options.contains('background')
        return -1

    def do_startup(self):
        Adw.Application.do_startup(self)
        self.hold()  # stay alive without windows: this is a background agent
        self.settings = Gio.Settings.new(SETTINGS_ID)
        self.dev = os.environ.get('SYSTEMD_CRYPT_AUTOMOUNT_BUS') == 'session'
        if not self.dev:  # don't point login autostart at a development tree
            self.settings.connect('changed::autostart', lambda *_: self._sync_autostart())
            self._sync_autostart()
        self.store = PassphraseStore()
        self.store.purge_expired()
        GLib.timeout_add_seconds(300, lambda: self.store.purge_expired() is not None)
        bus = Gio.BusType.SESSION if self.dev else Gio.BusType.SYSTEM
        self.client = HelperClient(bus)
        self.client.connect('drives-changed', lambda *_: self.refresh())
        self.client.connect('drive-removed', lambda _c, cid: self._on_removed(cid))
        for name, cb in (('show-drives', lambda *_: self._show_window()),
                         ('quit', lambda *_: self.quit())):
            a = Gio.SimpleAction.new(name, None)
            a.connect('activate', cb)
            self.add_action(a)
        self.refresh()

    def do_activate(self):
        if self._background:
            self._background = False
            return
        self._show_window()

    def _show_window(self):
        if self.window is None:
            self.window = DrivesWindow(self)
            self.window.connect('close-request', self._on_window_closed)
            self.refresh()
        self.window.present()

    def _on_window_closed(self, *_):
        self.window = None
        return False

    # -- autostart -------------------------------------------------------------

    def _sync_autostart(self):
        path = os.path.join(GLib.get_user_config_dir(), 'autostart', f'{APP_ID}.desktop')
        if self.settings.get_boolean('autostart'):
            exe = sys.argv[0] if os.path.isabs(sys.argv[0]) else 'systemd-crypt-automount'
            text = ('[Desktop Entry]\nType=Application\nName=Backup Drives\n'
                    f'Exec={exe} --background\nIcon={APP_ID}\nNoDisplay=true\n'
                    'X-GNOME-Autostart-enabled=true\n')
            os.makedirs(os.path.dirname(path), exist_ok=True)
            if FS_read(path) != text:
                with open(path, 'w') as f:
                    f.write(text)
        elif os.path.exists(path):
            os.unlink(path)

    # -- discovery -------------------------------------------------------------

    def refresh(self):
        if self._refreshing:
            return
        self._refreshing = True
        self.client.drives(self._on_drives)

    def _on_drives(self, drives, err):
        self._refreshing = False
        if self.window:
            self.window.update(drives, err)
        if err:
            return
        self.drives = {d['id']: d for d in drives}
        self._handled &= set(self.drives)
        self._removed_shown &= {cid for cid, d in self.drives.items() if d.get('present') is False}
        for d in drives:
            if (d.get('status') == 'available' and d.get('complete') and d['id'] not in self._handled
                    and self.settings.get_boolean('auto-prompt')):
                self._handled.add(d['id'])
                self.offer(d)
            if d.get('status') == 'mounted' and d.get('present') is False:
                self._on_removed(d['id'])

    def offer(self, d, manual=False):
        """A backup appeared (or the user clicked Mount): unlock it, asking only if needed."""
        cid = d['id']
        if cid in self._dialogs:
            self._dialogs[cid].present()
            return
        self._handled.add(cid)
        if d['kind'] == 'luks':
            self._with_info(d, {'name': d.get('name'), 'needs_passphrase': True}, manual)
            return

        def inspected(info, err):
            if err:
                self._notify(cid, f'Couldn’t read “{d.get("name")}”', str(err))
                return
            self._with_info(d, info, manual)
        self.client.inspect(cid, None, inspected)

    def _with_info(self, d, info, manual):
        cid = d['id']
        if not info.get('needs_passphrase'):
            if manual:
                self._dialog(cid, UnlockWindow(self, d, info))
            else:  # unencrypted: mount read-only straight away, like any removable disk
                self.unlock(d, '', True, (), None, lambda r, e: self._mounted_quietly(d, r, e))
            return
        stored = self.store.lookup(cid)
        if stored and not manual:
            def done(res, err):
                if err and err.code == 'bad-passphrase':
                    self.store.forget(cid)  # it changed; ask instead
                    self._dialog(cid, UnlockWindow(self, d, info))
                else:
                    self._mounted_quietly(d, res, err)
            self.unlock(d, stored, True, (), None, done)
            return
        self._dialog(cid, UnlockWindow(self, d, info))

    def _dialog(self, cid, win):
        self._dialogs[cid] = win
        win.connect('close-request', lambda *_: self._dialogs.pop(cid, None) and False)
        win.present()

    def _mounted_quietly(self, d, res, err):
        if err:
            self._notify(d['id'], f'Couldn’t mount “{d.get("name")}”', str(err))
        else:
            self._notify(d['id'], f'Mounted “{res.get("name")}”', f'Read-only at {res.get("root")}'
                         if res.get('readonly') else f'At {res.get("root")}')

    def decline(self, cid):
        """The user closed the unlock dialog: undo the inspection import."""
        d = self.drives.get(cid)
        if d and d.get('status') != 'mounted':
            self.client.release(cid)

    def unlock(self, d, passphrase, readonly, envs, progress, done):
        self.client.unlock(d['id'], passphrase, readonly, envs, progress, done)

    # -- removal ---------------------------------------------------------------

    def _on_removed(self, cid):
        if cid in self._removed_shown:
            return
        self._removed_shown.add(cid)
        self._handled.discard(cid)  # offer it again when it's plugged back in
        d = self.drives.get(cid, {'id': cid, 'name': cid})
        old = self._dialogs.pop(cid, None)
        if old:
            old.destroy()
        self.client.users(cid, lambda users, _e: self._dialog(cid, EjectWindow(self, d, users or [], True)))

    def request_eject(self, d):
        def got(users, err):
            if users:
                self._dialog(d['id'], EjectWindow(self, d, users, False))
            else:
                self.eject(d, False, None, lambda r, e: self._ejected(d, r, e))
        self.client.users(d['id'], got)

    def _ejected(self, d, res, err):
        msg = (f'Couldn’t eject “{d.get("name")}”', str(err)) if err else (
            f'“{d.get("name")}” can be unplugged', 'Everything on it was unmounted and closed.')
        if self.window:
            self.window.toasts.add_toast(Adw.Toast(title=msg[0], timeout=4))
        else:
            self._notify(d['id'], *msg)

    def eject(self, d, kill, progress, done):
        self.client.eject(d['id'], kill, progress, done)

    # -- actions ---------------------------------------------------------------

    def open_folder(self, path):
        if path:
            Gtk.FileLauncher.new(Gio.File.new_for_path(path)).launch(self.get_active_window(), None, None)

    def scan_with_funnelcake(self, path):
        if not path:
            return
        info = Gio.DesktopAppInfo.new(f'{FUNNELCAKE_ID}.desktop')
        if info:
            info.launch([Gio.File.new_for_path(path)], None)
        else:
            Gio.Subprocess.new(['funnelcake', path], Gio.SubprocessFlags.NONE)

    def _notify(self, cid, title, body):
        n = Gio.Notification.new(title)
        n.set_body(body)
        n.set_default_action('app.show-drives')
        self.send_notification(f'drive-{cid}', n)


def funnelcake_installed() -> bool:
    return (Gio.DesktopAppInfo.new(f'{FUNNELCAKE_ID}.desktop') is not None
            or GLib.find_program_in_path('funnelcake') is not None)


def FS_read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def main() -> int:
    return MounterApplication().run(sys.argv)


if __name__ == '__main__':
    sys.exit(main())
