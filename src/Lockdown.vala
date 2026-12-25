/* While a parent manages this computer, turning Tailscale off, pointing it elsewhere or removing the link takes the
 * parent: a polkit admin rule names only the remote administrators for those. The child's own account is Standard,
 * and a local administrator's password is not enough either. */
namespace Family {
    using OculusLink;

    public class Lockdown : Object {
        /* Not constants so that tests can write elsewhere */
        public static string marker = "/etc/oculus/family-managed";
        public static string rules_path = "/etc/polkit-1/rules.d/47-oculus-family.rules";

        private Tailnet tailnet;

        public Lockdown (Tailnet tailnet) {
            this.tailnet = tailnet;
        }

        public const string RULES_TEXT = """// Written by oculus-familyd while this computer is managed by a parent; removed with the last link.
// Sorts before 48-oculus-admin.rules: for these actions only the parent's remote administrator account counts.
polkit.addAdminRule(function(action, subject) {
    var helper = action.id === "org.freedesktop.policykit.exec" &&
        action.lookup("program") === "/usr/libexec/oculus-tailscale" &&
        action.lookup("command_line") !== "/usr/libexec/oculus-tailscale status";
    var service = action.id === "org.freedesktop.systemd1.manage-units" &&
        ["tailscaled.service", "oculus-familyd.service"].indexOf(action.lookup("unit")) >= 0;
    var family = action.id === "com.oculusdesktop.family.unlink" ||
        action.id === "com.oculusdesktop.family.invite";
    if (helper || service || family) {
        return ["unix-group:oculus-remote-admin"];
    }
});
""";

        /* Actions polkit would otherwise remember for a few minutes, letting one approval cover what follows. Only
         * ones whose default is auth_admin_keep belong here: naming one that needs no password would start asking */
        private static string no_keep_rule (string[] users) {
            var quoted = new StringBuilder ();
            foreach (unowned var user in users) {
                if (Regex.match_simple ("^[a-z_][a-z0-9_.-]*$", user)) {
                    quoted.append_printf ("\"%s\", ", user);
                }
            }
            return """
// A supervised account is asked every time
polkit.addRule(function(action, subject) {
    var users = [%s];
    var kept = [
        "org.freedesktop.systemd1.manage-units", "org.freedesktop.systemd1.manage-unit-files",
        "org.freedesktop.systemd1.reload-daemon", "org.freedesktop.NetworkManager.settings.modify.system",
        "org.freedesktop.accounts.user-administration", "org.freedesktop.Flatpak.app-install",
        "org.freedesktop.Flatpak.runtime-install",
        "org.freedesktop.Flatpak.configure-remote",
        // Letting an app run services on the computer: an app's own part is otherwise the account's to allow
        "com.oculusdesktop.appservices.approve-personal"
    ];
    if (users.indexOf(subject.user) >= 0 && kept.indexOf(action.id) >= 0) {
        return polkit.Result.AUTH_ADMIN;
    }
});
""".printf (quoted.str);
        }

        /* A supervised account installs system updates itself: a parent has nothing to decide there, and rolling
         * back (which stays asking) is the only way to undo one. The same actions 50-oculus-bootc.rules gives
         * administrators, minus `bootc rollback`; oculusAtDesk() comes from 45-oculus-at-the-desk.rules. */
        private static string update_rule (string[] users) {
            var quoted = new StringBuilder ();
            foreach (unowned var user in users) {
                if (Regex.match_simple ("^[a-z_][a-z0-9_.-]*$", user)) {
                    quoted.append_printf ("\"%s\", ", user);
                }
            }
            return """
// A supervised account may install and restart into system updates
polkit.addRule(function(action, subject) {
    var users = [%s];
    if (users.indexOf(subject.user) < 0 || !oculusAtDesk(subject)) {
        return;
    }
    if (action.id === "org.freedesktop.login1.reboot" ||
        action.id === "org.freedesktop.login1.reboot-multiple-sessions") {
        return polkit.Result.YES;
    }
    if (action.id !== "org.freedesktop.policykit.exec") {
        return;
    }
    var program = action.lookup("program");
    var cmd = action.lookup("command_line") || "";
    if ((program === "/usr/bin/bootc" &&
         /^\/usr\/bin\/bootc (upgrade|status)( (--check|--quiet|--format[= ]json))*$/.test(cmd)) ||
        (program === "/usr/libexec/oculus-bootc-upgrade" && cmd === "/usr/libexec/oculus-bootc-upgrade") ||
        (program === "/usr/libexec/oculus-bootc-status-snapshot" &&
         /^\/usr\/libexec\/oculus-bootc-status-snapshot( --force-check)?$/.test(cmd))) {
        return polkit.Result.YES;
    }
});
""".printf (quoted.str);
        }

        public async void apply (bool managed, string[] supervised) {
            var rules = RULES_TEXT + no_keep_rule (supervised) + update_rule (supervised);
            try {
                if (managed) {
                    DirUtils.create_with_parents (Path.get_dirname (marker), 0755);
                    write_if_changed (marker, "A parent manages this computer (oculus-familyd).\n", 0644);
                    write_if_changed (rules_path, rules, 0644);
                } else {
                    FileUtils.unlink (marker);
                    FileUtils.unlink (rules_path);
                }
            } catch (GLib.Error e) {
                critical ("Could not change the lock on Tailscale: %s", e.message);
            }
            if (managed) {
                yield enforce ();
            }
        }

        private static void write_if_changed (string path, string contents, int mode) throws GLib.Error {
            string current = "";
            if (FileUtils.test (path, FileTest.EXISTS)) {
                FileUtils.get_contents (path, out current);
            }
            if (current != contents) {
                FileUtils.set_contents_full (path, contents, -1, FileSetContentsFlags.CONSISTENT, mode);
            }
        }

        /* Called now and then on a managed computer: keep tailscaled running and connected, with no operator. */
        public async void enforce () {
            try {
                var active = new Subprocess.newv ({ "systemctl", "is-active", "--quiet", "tailscaled.service" },
                                                  SubprocessFlags.NONE);
                yield active.wait_async ();
                if (!active.get_successful ()) {
                    var start = new Subprocess.newv ({ "systemctl", "enable", "--now", "tailscaled.service" },
                                                     SubprocessFlags.STDERR_SILENCE);
                    yield start.wait_async ();
                    return;
                }
                var prefs = parse_object (yield tailnet.run ({ "debug", "prefs" }));
                if (str (prefs, "OperatorUser") != "") {
                    yield tailnet.run ({ "set", "--operator=" });
                }
                // Signed in but switched off. Signing out can't be undone from here.
                if (prefs.has_member ("WantRunning") && !prefs.get_boolean_member ("WantRunning")) {
                    yield tailnet.run ({ "up" });
                }
            } catch (GLib.Error e) {
                debug ("Could not check Tailscale: %s", e.message);
            }
        }
    }
}
