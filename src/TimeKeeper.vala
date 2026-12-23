/* Screen Time on this computer: counts what each limited account uses, and when the time runs out locks its screen
 * and, ten minutes later, ends the session. Sign-in and unlock ask `may_use` (pam_oculus_family).
 *
 * The service counts for itself: anything running in the child's own session could be stopped or lied to. */
namespace Family {
    using OculusLink;

    public class TimeStatus : Object {
        public bool limited;
        public bool allowed = true;
        public uint64 remaining;
        public uint64 used;
        /* Why not, when `allowed` is false */
        public string reason = "";
    }

    /* Vala's nullable numbers are pointers that are easy to get wrong in a table: a plain object instead */
    private class Count {
        public int64 value;

        public Count (int64 value) {
            this.value = value;
        }
    }

    private class SessionInfo {
        public string id;
        public string path;
        public uint uid;
        public bool in_use;
        public bool locked;
    }

    public class TimeKeeper : Object {
        /* An account was at the screen for `seconds` more */
        public signal void used (uint uid, int64 seconds, bool limited);

        private const int INTERVAL = 10;
        private const int64 GRACE = 10 * 60 * TimeSpan.SECOND;

        private DBusConnection bus;
        private Mct.Manager manager;
        public Week week { get; private set; }
        /* uid to the date its weekend plan was last written into malcontent for */
        private HashTable<uint, string> applied = new HashTable<uint, string> (direct_hash, direct_equal);
        private string path;
        /* "uid/date" to seconds */
        private HashTable<string, Count> usage = new HashTable<string, Count> (str_hash, str_equal);
        /* uid to when its time was first found to be up */
        private HashTable<uint, Count> over_since = new HashTable<uint, Count> (direct_hash, direct_equal);
        private int64 last_tick;
        private bool ticking = false;

        public TimeKeeper (DBusConnection bus, string state_dir) {
            this.bus = bus;
            manager = new Mct.Manager (bus);
            path = Path.build_filename (state_dir, "usage.json");
            week = new Week (state_dir);
        }

        public void start () {
            load ();
            last_tick = get_monotonic_time ();
            Timeout.add_seconds (INTERVAL, () => {
                tick.begin ();
                return Source.CONTINUE;
            });
        }

        private static string today () {
            return new DateTime.now_local ().format ("%F");
        }

        private static string key (uint uid) {
            return "%u/%s".printf (uid, today ());
        }

        public uint64 used_today (uint uid) {
            unowned var used = usage[key (uid)];
            return used != null ? (uint64) used.value : 0;
        }

        /* Puts today's hours of a weekend plan into malcontent: once a day, or when `force`d by a change to it */
        public async void apply_week (uint uid, bool force) throws GLib.Error {
            var date = today ();
            var day = week.on (uid, new DateTime.now_local ());
            if (day == null || (!force && applied[uid] == date)) {
                return;
            }
            var current = yield manager.get_session_limits_async (
                (Posix.uid_t) uid, Mct.ManagerGetValueFlags.NONE, null);
            var builder = new Mct.SessionLimitsBuilder ();
            // Keeps any extra time a parent gave
            builder.set_from_instance (current);
            builder.set_daily_schedule (day.scheduled, day.start, day.end);
            builder.set_daily_limit (day.budgeted, day.daily);
            yield manager.set_session_limits_async (
                (Posix.uid_t) uid, builder.end (), Mct.ManagerSetValueFlags.NONE, null);
            applied[uid] = date;
        }

        private async void keep_week (uint uid) {
            try {
                yield apply_week (uid, false);
            } catch (GLib.Error e) {
                warning ("Could not set today’s hours for %u: %s", uid, e.message);
            }
        }

        private async Mct.SessionLimits? limits_of (uint uid) {
            // Before reading them: a sign-in right after midnight must not see yesterday's
            yield keep_week (uid);
            try {
                var limits = yield manager.get_session_limits_async (
                    (Posix.uid_t) uid, Mct.ManagerGetValueFlags.NONE, null);
                return limits.is_enabled () ? (owned) limits : null;
            } catch (GLib.Error e) {
                debug ("No limits for %u: %s", uid, e.message);
                return null;
            }
        }

        public async TimeStatus status (uint uid) {
            var status = new TimeStatus () { used = used_today (uid) };
            var limits = yield limits_of (uid);
            if (uid == 0 || limits == null) {
                return status;
            }
            uint64 remaining;
            bool enabled, extended;
            status.limited = true;
            status.allowed = limits.check_time_remaining (
                new DateTime.now_local (), status.used, out remaining, out enabled, out extended);
            status.remaining = remaining;
            if (!status.allowed) {
                status.reason = reason (limits, status.used);
            }
            return status;
        }

        private static string clock (uint seconds) {
            return "%02u:%02u".printf (seconds / 3600 % 24, seconds / 60 % 60);
        }

        private static string reason (Mct.SessionLimits limits, uint64 used) {
            uint daily, start, end;
            if (limits.get_daily_limit (out daily) && used >= daily) {
                return _("You’ve used all your screen time for today.");
            }
            if (limits.get_daily_schedule (out start, out end)) {
                return _("Screen time is from %s to %s.").printf (clock (start), clock (end));
            }
            return _("You have no screen time left.");
        }

        /* `minutes` more from now, or until midnight if 0 */
        public async void grant (uint uid, int minutes) throws GLib.Error {
            var limits = yield limits_of (uid);
            if (limits == null) {
                return;
            }
            var now = new DateTime.now_local ();
            var midnight = new DateTime.local (now.get_year (), now.get_month (), now.get_day_of_month (), 0, 0, 0)
                .add_days (1);
            var duration = minutes > 0 ? minutes * 60 : (int) (midnight.to_unix () - now.to_unix ());
            var builder = new Mct.SessionLimitsBuilder ();
            builder.set_from_instance (limits);
            builder.set_active_extension (now.to_unix (), duration);
            yield manager.set_session_limits_async (
                (Posix.uid_t) uid, builder.end (), Mct.ManagerSetValueFlags.NONE, null);
            over_since.remove (uid);
        }

        /* ---- Watching sessions ---- */

        private async Variant property (string object, string name) throws GLib.Error {
            var reply = yield bus.call (
                "org.freedesktop.login1", object, "org.freedesktop.DBus.Properties", "Get",
                new Variant ("(ss)", "org.freedesktop.login1.Session", name), new VariantType ("(v)"),
                DBusCallFlags.NONE, -1);
            Variant value;
            reply.get ("(v)", out value);
            return value;
        }

        /* The sessions at this computer's own screens */
        private async GenericArray<SessionInfo> sessions () throws GLib.Error {
            var reply = yield bus.call (
                "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                "ListSessions", null, new VariantType ("(a(susso))"), DBusCallFlags.NONE, -1);
            var result = new GenericArray<SessionInfo> ();
            var list = reply.get_child_value (0);
            for (size_t i = 0; i < list.n_children (); i++) {
                var entry = list.get_child_value (i);
                var session = new SessionInfo () {
                    id = entry.get_child_value (0).get_string (),
                    uid = entry.get_child_value (1).get_uint32 (),
                    path = entry.get_child_value (4).get_string ()
                };
                // Accounts, not the login screen or other services
                if (entry.get_child_value (3).get_string () == "" || session.uid < 1000) {
                    continue;
                }
                try {
                    var type = (yield property (session.path, "Type")).get_string ();
                    var kind = (yield property (session.path, "Class")).get_string ();
                    if (!kind.has_prefix ("user") || (type != "wayland" && type != "x11" && type != "tty")) {
                        continue;
                    }
                    session.locked = (yield property (session.path, "LockedHint")).get_boolean ();
                    session.in_use = !session.locked && (yield property (session.path, "Active")).get_boolean ();
                } catch (GLib.Error e) {
                    // Gone in the meantime
                    debug ("%s", e.message);
                    continue;
                }
                result.add (session);
            }
            return result;
        }

        private async void manage (string method, string session) {
            try {
                yield bus.call (
                    "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                    method, new Variant ("(s)", session), null, DBusCallFlags.NONE, -1);
            } catch (GLib.Error e) {
                warning ("%s %s: %s", method, session, e.message);
            }
        }

        private async void tick () {
            if (ticking) {
                return;
            }
            ticking = true;
            // The monotonic clock stands still while asleep, so that isn't counted
            var now = get_monotonic_time ();
            var elapsed = (uint64) int64.min ((now - last_tick) / TimeSpan.SECOND, 3 * INTERVAL);
            last_tick = now;
            // Also for accounts that aren't signed in: their parent reads these
            foreach (var uid in week.accounts ()) {
                yield keep_week (uid);
            }
            try {
                var all = yield sessions ();
                var users = new GenericSet<uint> (direct_hash, direct_equal);
                var in_use = new GenericSet<uint> (direct_hash, direct_equal);
                foreach (unowned var session in all.data) {
                    users.add (session.uid);
                    if (session.in_use) {
                        in_use.add (session.uid);
                    }
                }

                uint[] ids = {};
                users.foreach ((uid) => ids += uid);
                var changed = false;
                foreach (var uid in ids) {
                    if (in_use.contains (uid)) {
                        usage[key (uid)] = new Count ((int64) (used_today (uid) + elapsed));
                        changed = true;
                    }
                    var state = yield status (uid);
                    if (in_use.contains (uid)) {
                        used (uid, (int64) elapsed, state.limited);
                    }
                    if (state.allowed) {
                        over_since.remove (uid);
                        continue;
                    }
                    if (over_since[uid] == null) {
                        over_since[uid] = new Count (now);
                        message ("Screen time is up for %u", uid);
                    }
                    var since = over_since[uid].value;
                    foreach (unowned var session in all.data) {
                        if (session.uid != uid) {
                            continue;
                        }
                        if (now - since >= GRACE) {
                            yield manage ("TerminateSession", session.id);
                        } else if (!session.locked) {
                            yield manage ("LockSession", session.id);
                        }
                    }
                }
                if (changed) {
                    save ();
                }
            } catch (GLib.Error e) {
                warning ("Could not check screen time: %s", e.message);
            }
            ticking = false;
        }

        /* ---- What was used, over the last week ---- */

        private void load () {
            var parser = new Json.Parser ();
            try {
                parser.load_from_file (path);
            } catch (GLib.Error e) {
                return;
            }
            var root = parser.get_root ();
            if (root == null || root.get_node_type () != Json.NodeType.OBJECT) {
                return;
            }
            var object = root.get_object ();
            foreach (var name in object.get_members ()) {
                usage[name] = new Count (object.get_int_member (name));
            }
        }

        private void save () {
            var oldest = new DateTime.now_local ().add_days (-7).format ("%F");
            var builder = new Json.Builder ();
            builder.begin_object ();
            usage.foreach_remove ((name, used) => name.substring (name.index_of_char ('/') + 1) < oldest);
            usage.foreach ((name, used) => builder.set_member_name (name).add_int_value (used.value));
            builder.end_object ();
            try {
                FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            } catch (GLib.Error e) {
                warning ("Could not save the screen time used: %s", e.message);
            }
        }
    }
}
