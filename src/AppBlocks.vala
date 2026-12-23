/* The apps each account is not allowed: keeps the guard (app-guard.c) told, says when something was refused, and
 * unblocks what a parent agrees to. */
namespace Family {
    using OculusLink;

    [CCode (cheader_filename = "app-guard.h", has_target = true)]
    private delegate void GuardDenied (uint uid, string path);

    [CCode (cheader_filename = "app-guard.h", cname = "family_guard_start")]
    private extern bool guard_start (GuardDenied denied) throws GLib.Error;

    [CCode (cheader_filename = "app-guard.h", cname = "family_guard_set")]
    private extern void guard_set ([CCode (array_length = false)] uint[] uids,
                                   [CCode (array_length = false)] string[] paths, int n);

    public class AppBlocks : Object {
        /* Programs that start other things: blocking one of these would block far more than the app */
        private const string[] LAUNCHERS = {
            "bash", "busctl", "env", "flatpak", "gapplication", "gdbus", "gio", "pkexec", "python3", "sh", "sudo",
            "systemd-run", "xdg-open"
        };

        /* An account was refused a program */
        public signal void refused (uint uid, string path);

        private Mct.Manager manager;
        private bool guarding = false;

        public AppBlocks (DBusConnection bus) {
            manager = new Mct.Manager (bus);
        }

        public void start (uid_t[] users) {
            try {
                guarding = guard_start (on_denied);
            } catch (GLib.Error e) {
                critical ("Blocked apps can't be stopped from starting: %s", e.message);
            }
            apply.begin (users);
        }

        private void on_denied (uint uid, string path) {
            refused (uid, path);
        }

        /* The blocked list of an account: paths and Flatpak refs */
        public async string[] blocked (uid_t uid) {
            try {
                var filter = (yield manager.get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null))
                    .serialize ();
                var list = filter.lookup_value ("AppFilter", new VariantType ("(bas)"));
                // An allow list isn't something Screen Time sets
                if (list != null && !list.get_child_value (0).get_boolean ()) {
                    return list.get_child_value (1).dup_strv ();
                }
            } catch (GLib.Error e) {
                debug ("No app filter for %u: %s", (uint) uid, e.message);
            }
            return {};
        }

        public async void apply (uid_t[] users) {
            if (!guarding) {
                return;
            }
            uint[] uids = {};
            string[] paths = {};
            var ids = users.copy ();
            foreach (var uid in ids) {
                foreach (unowned var key in yield blocked (uid)) {
                    if (key.has_prefix ("/") && !(Path.get_basename (key) in LAUNCHERS)) {
                        uids += (uint) uid;
                        paths += key;
                    }
                }
            }
            guard_set (uids, paths, paths.length);
        }

        /* A parent agreed to an Android app: the Android service lets that one be installed */
        public async void approve_android (uid_t uid, string package) throws GLib.Error {
            var current = (yield manager.get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null))
                .serialize ();
            var list = current.lookup_value ("AppFilter", new VariantType ("(bas)"));
            if (list != null && list.get_child_value (0).get_boolean ()) {
                throw new GLib.IOError.NOT_SUPPORTED ("The account has an allow list");
            }
            string[] entries = yield blocked (uid);
            var approval = AndroidApps.APPROVED + package;
            if (!(approval in entries)) {
                entries += approval;
            }
            var values = new VariantDict (current);
            values.insert_value ("AppFilter",
                                 new Variant.tuple ({ new Variant.boolean (false), new Variant.strv (entries) }));
            yield manager.set_app_filter_async (
                uid, Mct.AppFilter.deserialize (values.end (), uid), Mct.ManagerSetValueFlags.NONE, null);
        }

        /* Holds back what the account's AI features that are not allowed stand for (Drift, Atelier, Cabinet, the agent
         * launcher). With `release`, what the allowed features stand for is let go again: a parent just allowed them. */
        public async void sync_ai (uid_t uid, string[] allowed, bool release) throws GLib.Error {
            var current = yield blocked (uid);
            var refs = AiPolicy.installed_refs ();
            string[] want = AiPolicy.blocks_for (allowed, refs);
            string[] left = {};
            var changed = false;
            foreach (unowned var entry in current) {
                var feature = AiPolicy.feature_of (entry);
                if (release && feature != "" && feature in allowed) {
                    changed = true;
                } else {
                    left += entry;
                }
            }
            foreach (unowned var key in want) {
                if (!(key in left)) {
                    left += key;
                    changed = true;
                }
            }
            if (!changed) {
                return;
            }
            var values = new VariantDict ((yield manager.get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null))
                                          .serialize ());
            values.insert_value ("AppFilter",
                                 new Variant.tuple ({ new Variant.boolean (false), new Variant.strv (left) }));
            yield manager.set_app_filter_async (
                uid, Mct.AppFilter.deserialize (values.end (), uid), Mct.ManagerSetValueFlags.NONE, null);
        }

        public async void unblock (uid_t uid, string key) throws GLib.Error {
            var current = (yield manager.get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null))
                .serialize ();
            var values = new VariantDict (current);
            string[] left = {};
            foreach (unowned var entry in yield blocked (uid)) {
                if (entry != key) {
                    left += entry;
                }
            }
            values.insert_value ("AppFilter",
                                 new Variant.tuple ({ new Variant.boolean (false), new Variant.strv (left) }));
            yield manager.set_app_filter_async (
                uid, Mct.AppFilter.deserialize (values.end (), uid), Mct.ManagerSetValueFlags.NONE, null);
        }
    }
}
