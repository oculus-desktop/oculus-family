cc = meson.get_compiler('c')
shared_module(
    'pam_oculus_family',
    'pam_oculus_family.c',
    name_prefix: '',
    dependencies: [dependency('gio-2.0'), cc.find_library('pam', has_headers: 'security/pam_modules.h')],
    install: true,
    install_dir: get_option('prefix') / get_option('libdir') / 'security'
)
