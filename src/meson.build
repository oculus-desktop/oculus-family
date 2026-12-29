# What the tests exercise without a daemon
core_files = files('Protocol.vala', 'Store.vala', 'Sites.vala', 'Revision.vala', 'Requests.vala', 'Week.vala',
    'ActivityLog.vala', 'AndroidApps.vala', 'Access.vala', 'AiPolicy.vala', 'AccountMerge.vala')

# Holds requests for devices that are away. On Oculus the service does that itself: this is for the container, and
# only installed there
executable(
    'oculus-family-relay',
    'Protocol.vala', 'Relay.vala',
    dependencies: core_deps + [dependency('libsoup-3.0')],
    install: get_option('relay_only')
)

# The service itself but for Main.vala and the guard: also built into its test
daemon_files = files('RemoteAdmin.vala', 'Lockdown.vala', 'Server.vala', 'Client.vala', 'WebFilters.vala',
    'Policies.vala', 'Apps.vala', 'Monitor.vala', 'Courier.vala', 'TimeKeeper.vala', 'AppUsage.vala', 'AppBlocks.vala',
    'Asking.vala', 'Catalog.vala', 'Daemon.vala', 'Ports.vala')

if not get_option('relay_only')
    executable(
        'oculus-familyd',
        core_files,
        daemon_files,
        'Main.vala',
        'app-guard.c',
        include_directories: include_directories('.'),
        dependencies: core_deps + [
            dependency('gio-unix-2.0'),
            dependency('libsoup-3.0'),
            dependency('polkit-gobject-1'),
            dependency('malcontent-0'),
            dependency('appstream', version: '>=1.0'),
            valac.find_library('posix'),
        ],
        vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
        install: true,
        install_dir: libexecdir
    )

    executable(
        'oculus-family-agent',
        'Agent.vala', 'Access.vala', 'Viewer.vala', 'Ports.vala',
        dependencies: [
            dependency('gio-2.0'),
            dependency('gio-unix-2.0'),
            dependency('json-glib-1.0'),
            dependency('gtk4'),
            valac.find_library('posix'),
            dependency('granite-9', version: '>=9.0.0'),
            dependency('oculus-link-1'),
        ],
        vala_args: ['--vapidir', meson.project_source_root() / 'vapi', '--pkg', 'config'],
        install: true,
        install_dir: libexecdir
    )
endif
