/* What supervised accounts watched, visited and opened, as their apps reported it through the account's activity log
 * (oculus-activity), and whether that is being recorded. The copy here is the parent's: nothing the account can do
 * removes from it. Recording is on unless a parent turned it off. */
namespace Family {
    using OculusLink;

    public class ActivityEntry {
        public int64 time;
        public int64 seconds;
        public string verb = "";
        public string kind = "";
        public string url = "";
        public string title = "";
        public string source = "";
        public string app = "";
        public string app_name = "";
        /* The same thing reported again, for instance a video watched further, updates its entry */
        public string key = "";
    }

    private class ActivityList {
        public GenericArray<ActivityEntry> entries = new GenericArray<ActivityEntry> ();
        /* Reports in the minute that started at `since` */
        public int reports = 0;
        public int64 since = 0;
    }

    public class ActivityLog : Object {
        private const int DAYS = 28;
        private const int MAX_ENTRIES = 5000;
        private const int PER_MINUTE = 120;
        /* What one answer holds, to keep it a sensible size */
        private const int PER_DAY = 1000;
        private const int MAX_TEXT = 300;
        private const int MAX_URL = 2000;
        private const int64 SAVE_EVERY = 60 * TimeSpan.SECOND;
        private const string[] STRINGS = { "verb", "kind", "url", "title", "source", "app", "app-name", "key" };

        private string path;
        private HashTable<uint, ActivityList> accounts = new HashTable<uint, ActivityList> (direct_hash, direct_equal);
        private GenericSet<uint> off = new GenericSet<uint> (direct_hash, direct_equal);
        private int64 saved = 0;
        private bool dirty = false;

        public ActivityLog (string state_dir) {
            path = Path.build_filename (state_dir, "activity.json");
            load ();
        }

        public bool recording (uint uid) {
            return !off.contains (uid);
        }

        public void set_recording (uint uid, bool record) {
            if (record) {
                off.remove (uid);
            } else {
                off.add (uid);
            }
            dirty = true;
            save (true);
        }

        /* The account is no longer anybody's to watch */
        public void forget (uint uid) {
            accounts.remove (uid);
            off.remove (uid);
            dirty = true;
            save (true);
        }

        private static string text (HashTable<string, Variant> values, string name, int longest) {
            var value = values[name];
            if (value == null || !value.is_of_type (VariantType.STRING)) {
                return "";
            }
            var out_text = new StringBuilder ();
            unowned string given = value.get_string ();
            unichar c = 0;
            var count = 0;
            for (var i = 0; count < longest && given.get_next_char (ref i, out c); count++) {
                out_text.append_unichar (c.iscntrl () ? ' ' : c);
            }
            return out_text.str.strip ();
        }

        /* Returns whether the report was kept. `now` is this computer's clock: the account's say isn't taken. */
        public bool add (uint uid, HashTable<string, Variant> values, int64 now) {
            if (!recording (uid)) {
                return false;
            }
            var entry = new ActivityEntry () {
                time = now,
                verb = text (values, "verb", MAX_TEXT),
                kind = text (values, "kind", MAX_TEXT),
                url = text (values, "url", MAX_URL),
                title = text (values, "title", MAX_TEXT),
                source = text (values, "source", MAX_TEXT),
                app = text (values, "app", MAX_TEXT),
                app_name = text (values, "app-name", MAX_TEXT),
                key = text (values, "key", MAX_TEXT)
            };
            var seconds = values["seconds"];
            if (seconds != null && seconds.is_of_type (VariantType.UINT32)) {
                entry.seconds = int64.min (seconds.get_uint32 (), 24 * 3600);
            }
            if (!(entry.verb == "watched" || entry.verb == "visited" || entry.verb == "opened")
                || !(entry.kind == "video" || entry.kind == "webpage" || entry.kind == "file")) {
                return false;
            }
            // A parent gets the name of a file, not where it is
            if (entry.url.has_prefix ("file:")) {
                entry.url = "";
            }
            if (entry.url == "" && entry.title == "") {
                return false;
            }

            var list = accounts[uid];
            if (list == null) {
                list = new ActivityList ();
                accounts[uid] = list;
            }
            if (now - list.since >= 60) {
                list.since = now;
                list.reports = 0;
            }
            if (++list.reports > PER_MINUTE) {
                return false;
            }

            if (entry.key != "") {
                for (var i = list.entries.length - 1; i >= 0; i--) {
                    unowned var earlier = list.entries[i];
                    if (earlier.key == entry.key) {
                        // It stays where and when it began
                        entry.time = earlier.time;
                        entry.seconds = int64.max (entry.seconds, earlier.seconds);
                        list.entries[i] = entry;
                        dirty = true;
                        return true;
                    }
                }
            }
            list.entries.add (entry);
            if (list.entries.length > MAX_ENTRIES) {
                list.entries.remove_index (0);
            }
            dirty = true;
            return true;
        }

        private static string date_of (int64 time) {
            return new DateTime.from_unix_local (time).format ("%F");
        }

        /* One day of an account, newest first, and which days there are to ask for. `date` "" is today. */
        public string to_json_day (uint uid, string date) {
            var wanted = date != "" ? date : new DateTime.now_local ().format ("%F");
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("date").add_string_value (wanted);
            builder.set_member_name ("record").add_boolean_value (recording (uid));

            var list = accounts[uid];
            var dates = new GenericArray<string> ();
            var found = new GenericArray<ActivityEntry> ();
            if (list != null) {
                var last = "";
                for (var i = list.entries.length - 1; i >= 0; i--) {
                    unowned var entry = list.entries[i];
                    var day = date_of (entry.time);
                    if (day != last) {
                        last = day;
                        dates.add (day);
                    }
                    if (day == wanted && found.length < PER_DAY) {
                        found.add (entry);
                    }
                }
            }
            builder.set_member_name ("days").begin_array ();
            for (var i = 0; i < dates.length; i++) {
                builder.add_string_value (dates[i]);
            }
            builder.end_array ();

            builder.set_member_name ("events").begin_array ();
            for (var i = 0; i < found.length; i++) {
                write (builder, found[i], false);
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        private static void write (Json.Builder builder, ActivityEntry entry, bool with_key) {
            builder.begin_object ();
            builder.set_member_name ("time").add_int_value (entry.time);
            builder.set_member_name ("seconds").add_int_value (entry.seconds);
            builder.set_member_name ("verb").add_string_value (entry.verb);
            builder.set_member_name ("kind").add_string_value (entry.kind);
            builder.set_member_name ("url").add_string_value (entry.url);
            builder.set_member_name ("title").add_string_value (entry.title);
            builder.set_member_name ("source").add_string_value (entry.source);
            builder.set_member_name ("app").add_string_value (entry.app);
            builder.set_member_name ("app-name").add_string_value (entry.app_name);
            if (with_key) {
                builder.set_member_name ("key").add_string_value (entry.key);
            }
            builder.end_object ();
        }

        private void load () {
            var parser = new Json.Parser ();
            try {
                parser.load_from_file (path);
                var root = parser.get_root ().get_object ();
                foreach (var element in root.get_array_member ("off").get_elements ()) {
                    off.add ((uint) element.get_int ());
                }
                var saved_accounts = root.get_object_member ("accounts");
                foreach (var uid in saved_accounts.get_members ()) {
                    var list = new ActivityList ();
                    foreach (var element in saved_accounts.get_array_member (uid).get_elements ()) {
                        var object = element.get_object ();
                        string[] strings = {};
                        foreach (unowned var name in STRINGS) {
                            strings += object.get_string_member (name);
                        }
                        list.entries.add (new ActivityEntry () {
                            time = object.get_int_member ("time"), seconds = object.get_int_member ("seconds"),
                            verb = strings[0], kind = strings[1], url = strings[2], title = strings[3],
                            source = strings[4], app = strings[5], app_name = strings[6], key = strings[7]
                        });
                    }
                    accounts[(uint) uint64.parse (uid)] = list;
                }
            } catch (GLib.Error e) {
                if (!(e is FileError.NOENT)) {
                    warning ("Could not read the activity history: %s", e.message);
                }
            }
        }

        /* Writes what changed, at most once a minute unless `now` */
        public void save (bool now = false) {
            if (!now && (!dirty || get_monotonic_time () - saved < SAVE_EVERY)) {
                return;
            }
            saved = get_monotonic_time ();
            dirty = false;

            var oldest = new DateTime.now_local ().add_days (1 - DAYS).format ("%F");
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("off").begin_array ();
            off.foreach ((uid) => builder.add_int_value (uid));
            builder.end_array ();
            builder.set_member_name ("accounts").begin_object ();
            accounts.foreach ((uid, list) => {
                while (list.entries.length > 0 && date_of (list.entries[0].time) < oldest) {
                    list.entries.remove_index (0);
                }
                builder.set_member_name ("%u".printf (uid)).begin_array ();
                for (var i = 0; i < list.entries.length; i++) {
                    write (builder, list.entries[i], true);
                }
                builder.end_array ();
            });
            builder.end_object ();
            builder.end_object ();
            try {
                FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            } catch (GLib.Error e) {
                warning ("Could not save the activity history: %s", e.message);
            }
        }
    }
}
