project('systemd-crypt-automount',
  version: '0.1.1',
  meson_version: '>= 1.0.0',
  license: 'GPL-3.0-or-later',
  default_options: ['warning_level=2'],
)

# The version above is the single source of truth: merging a PR that changes
# it to a version with no tag yet tags it and publishes a GitHub release.

application_id = 'io.github.un1tz3r0.SystemdCryptAutomount'
helper_name = application_id + '.Helper'

gnome = import('gnome')
python = import('python')
py = python.find_installation('python3')

gi_check = run_command(py, '-c', '''
import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Adw", "1")
from gi.repository import Adw, Gtk
assert (Gtk.MAJOR_VERSION, Gtk.MINOR_VERSION) >= (4, 10), "GTK >= 4.10 required"
assert (Adw.MAJOR_VERSION, Adw.MINOR_VERSION) >= (1, 4), "libadwaita >= 1.4 required"
''', check: false)
if gi_check.returncode() != 0
  warning('PyGObject with GTK 4.10+ and libadwaita 1.4+ is needed at runtime:\n' + gi_check.stderr())
endif

pkgdatadir = get_option('prefix') / get_option('datadir') / meson.project_name()
# Root-owned copy of the helper's code. Kept apart from pkgdatadir so the
# root helper never imports the GTK agent's modules.
helperlibdir = get_option('prefix') / 'lib' / meson.project_name()
libexecdir = get_option('prefix') / get_option('libexecdir')

subdir('data')
subdir('src')

gnome.post_install(
  glib_compile_schemas: true,
  gtk_update_icon_cache: true,
  update_desktop_database: true,
)

devenv = environment()
devenv.prepend('PATH', meson.current_build_dir() / 'src')
devenv.set('GSETTINGS_SCHEMA_DIR', meson.current_build_dir() / 'data')
meson.add_devenv(devenv)

pytest = find_program('pytest', 'pytest-3', required: false)
if pytest.found()
  test('pytest', pytest, args: ['-q', meson.project_source_root() / 'tests'],
    workdir: meson.project_source_root())
endif
