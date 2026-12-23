unit = configuration_data()
unit.set('libexecdir', libexecdir)

configure_file(input: 'oculus-familyd.service.in', output: 'oculus-familyd.service', configuration: unit,
               install_dir: prefix / 'lib' / 'systemd' / 'system')
configure_file(input: 'com.oculusdesktop.Family1.service.in', output: 'com.oculusdesktop.Family1.service',
               configuration: unit, install_dir: datadir / 'dbus-1' / 'system-services')
configure_file(input: 'oculus-family-agent.service.in', output: 'oculus-family-agent.service', configuration: unit,
               install_dir: prefix / 'lib' / 'systemd' / 'user')
configure_file(input: 'com.oculusdesktop.FamilyAgent.service.in', output: 'com.oculusdesktop.FamilyAgent.service',
               configuration: unit, install_dir: datadir / 'dbus-1' / 'services')
# A parent's own desktop, off screen
configure_file(input: 'oculus-remote-desktop@.service.in', output: 'oculus-remote-desktop@.service',
               configuration: unit, install_dir: prefix / 'lib' / 'systemd' / 'system')
install_data('oculus-remote-desktop', install_dir: libexecdir, install_mode: 'rwxr-xr-x')
install_data('oculus-remote-desktop.pam', rename: 'oculus-remote-desktop', install_dir: prefix / 'lib' / 'pam.d')
install_data('filter-lists.json', install_dir: datadir / 'oculus-family')
install_data('oculus-daily.conf', install_dir: prefix / 'lib' / 'systemd' / 'system' / 'malcontent-webd-update.timer.d')
install_data('com.oculusdesktop.Family1.conf', install_dir: datadir / 'dbus-1' / 'system.d')
install_data('com.oculusdesktop.family.policy', install_dir: datadir / 'polkit-1' / 'actions')
install_data('oculus-family.sysusers', rename: 'oculus-family.conf', install_dir: prefix / 'lib' / 'sysusers.d')
install_data('oculus-family.firewalld.xml', rename: 'oculus-family.xml',
             install_dir: prefix / 'lib' / 'firewalld' / 'services')
configure_file(input: 'com.oculusdesktop.FamilyAgent.desktop.in', output: 'com.oculusdesktop.FamilyAgent.desktop',
               copy: true, install_dir: datadir / 'applications')
# A paired computer of the same person may ask for the account merge (oculus-pairing's handlers.d)
install_data('oculus-family.handler', rename: 'oculus-family.conf', install_dir: datadir / 'oculus-pairing' / 'handlers.d')
