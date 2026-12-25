test('family', executable('test-family', core_files, 'TestFamily.vala', 'Scratch.vala', dependencies: core_deps + [valac.find_library('posix')]))
test('family-ai', executable('test-family-ai', core_files, 'TestAi.vala', 'Scratch.vala', dependencies: core_deps + [valac.find_library('posix')]))
test('family-merge', executable('test-family-merge', core_files, 'TestMerge.vala', 'Scratch.vala', dependencies: core_deps + [valac.find_library('posix')]))

# The relay's container has none of the service's libraries
if not get_option('relay_only')
    # The whole service on a private bus, with fake programs, accounts and computers around it (see FakeWorld.vala)
    test_daemon = executable(
        'test-family-daemon',
        core_files,
        daemon_files,
        'TestDaemon.vala', 'FakeWorld.vala', 'Scratch.vala', 'fake-guard.c', 'fake-users.c',
        include_directories: include_directories('../src'),
        dependencies: core_deps + [
            dependency('gio-unix-2.0'),
            dependency('libsoup-3.0'),
            dependency('polkit-gobject-1'),
            dependency('malcontent-0'),
            dependency('appstream', version: '>=1.0'),
            valac.find_library('posix'),
        ],
        vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
        export_dynamic: true,
        build_by_default: false
    )
    # One at a time: the service listens on the loopback address at its own port
    test('family-daemon', test_daemon, is_parallel: false, timeout: 180)
endif
