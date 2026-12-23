project(
    'com.oculusdesktop.family',
    'vala', 'c',
    version: '27.0',
    meson_version: '>= 0.61'
)

i18n = import('i18n')

prefix = get_option('prefix')
libexecdir = prefix / get_option('libexecdir')
datadir = prefix / get_option('datadir')

add_project_arguments(
    '-DGETTEXT_PACKAGE="@0@"'.format(meson.project_name()),
    '-DLOCALEDIR="@0@"'.format(prefix / get_option('localedir')),
    '-DDATADIR="@0@"'.format(datadir),
    language: 'c'
)
link = subproject('oculus-link')
add_project_arguments('--vapidir', meson.current_source_dir() / 'vapi', language: 'vala')
link_vapidirs = link.get_variable('oculuslink_vapidir')
add_project_arguments('--vapidir', link_vapidirs[0], '--vapidir', link_vapidirs[1], '--pkg', 'oculus-link-1', language: 'vala')

valac = meson.get_compiler('vala')
core_deps = [
    dependency('glib-2.0', version: '>=2.74'),
    dependency('gio-2.0'),
    dependency('json-glib-1.0'),
    dependency('gee-0.8'),
    # Vala has no bindings for these two: the C compiler's view of them here, and vapi/oculus-sodium.vapi
    meson.get_compiler('c').find_library('sodium', has_headers: 'sodium.h'),
    meson.get_compiler('c').find_library('crypt', has_headers: 'crypt.h'),
    valac.find_library('oculus-sodium', dirs: link.get_variable('oculuslink_vapidir')[1], has_headers: []),
    link.get_variable('oculuslink_dep'),
]

if not get_option('relay_only')
    subdir('data')
    subdir('pam')
endif
subdir('src')
subdir('tests')
