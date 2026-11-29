conf = configuration_data()
conf.set('PYTHON', py.full_path())
conf.set('VERSION', meson.project_version())
conf.set('APP_ID', application_id)
conf.set('pkgdatadir', pkgdatadir)
conf.set('srcdir', meson.current_source_dir())
conf.set('builddir', meson.current_build_dir())

configure_file(
  input: 'systemd-crypt-automount.in',
  output: 'systemd-crypt-automount',
  configuration: conf,
  install: true,
  install_dir: get_option('bindir'),
  install_mode: 'rwxr-xr-x',
)

install_subdir('systemd_crypt_automount', install_dir: pkgdatadir,
  exclude_directories: ['__pycache__'])

# The root helper gets only the GTK-free modules; see tools/install-helper.sh.
helper_modules = files(
  'systemd_crypt_automount/__init__.py',
  'systemd_crypt_automount/api.py',
  'systemd_crypt_automount/model.py',
  'systemd_crypt_automount/ops.py',
  'systemd_crypt_automount/helper.py',
)
if get_option('system_helper')
  install_data(helper_modules, install_dir: helperlibdir / 'systemd_crypt_automount')
endif
