conf = configuration_data()
conf.set('APP_ID', application_id)
conf.set('VERSION', meson.project_version())
conf.set('libexecdir', libexecdir)
conf.set('helperlibdir', helperlibdir)

desktop_file = configure_file(
  input: application_id + '.desktop.in',
  output: application_id + '.desktop',
  configuration: conf,
  install: true,
  install_dir: get_option('datadir') / 'applications',
)

metainfo_file = configure_file(
  input: application_id + '.metainfo.xml.in',
  output: application_id + '.metainfo.xml',
  configuration: conf,
  install: true,
  install_dir: get_option('datadir') / 'metainfo',
)

install_data(application_id + '.gschema.xml',
  install_dir: get_option('datadir') / 'glib-2.0' / 'schemas')
gnome.compile_schemas(build_by_default: true, depend_files: files(application_id + '.gschema.xml'))

install_data('icons/' + application_id + '.svg',
  install_dir: get_option('datadir') / 'icons' / 'hicolor' / 'scalable' / 'apps')

if get_option('system_helper')
  if get_option('prefix') != '/usr'
    warning('system_helper: D-Bus, systemd and polkit only read their files under /usr; prefix is ' + get_option('prefix'))
  endif
  install_data('helper' / helper_name + '.service',
    install_dir: get_option('datadir') / 'dbus-1' / 'system-services')
  install_data('helper' / helper_name + '.conf',
    install_dir: get_option('datadir') / 'dbus-1' / 'system.d')
  install_data('helper' / helper_name + '.policy',
    install_dir: get_option('datadir') / 'polkit-1' / 'actions')
  configure_file(
    input: 'helper/systemd-crypt-automountd.service.in',
    output: 'systemd-crypt-automountd.service',
    configuration: conf,
    install: true,
    install_dir: get_option('prefix') / 'lib' / 'systemd' / 'system',
  )
  configure_file(
    input: 'helper/systemd-crypt-automountd.in',
    output: 'systemd-crypt-automountd',
    configuration: conf,
    install: true,
    install_dir: get_option('libexecdir'),
    install_mode: 'rwxr-xr-x',
  )
endif

desktop_utils = find_program('desktop-file-validate', required: false)
if desktop_utils.found()
  test('validate-desktop', desktop_utils, args: [desktop_file])
endif
appstreamcli = find_program('appstreamcli', required: false)
if appstreamcli.found()
  test('validate-metainfo', appstreamcli, args: ['validate', '--no-net', '--explain', metainfo_file])
endif
glib_compile_schemas = find_program('glib-compile-schemas', required: false)
if glib_compile_schemas.found()
  test('validate-schema', glib_compile_schemas, args: ['--strict', '--dry-run', meson.current_source_dir()])
endif
xmllint = find_program('xmllint', required: false)
if xmllint.found()
  test('validate-polkit-policy', xmllint, args: ['--noout', files('helper' / helper_name + '.policy')])
  test('validate-dbus-policy', xmllint, args: ['--noout', files('helper' / helper_name + '.conf')])
endif
