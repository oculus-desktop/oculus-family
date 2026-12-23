/* Which apps a supervised account used, when and for how long. The window manager says which app is in front; the
 * time is the service's own count (TimeKeeper), so a report that stops coming shows up as time nothing was said
 * about rather than as less time. */
namespace Family {
    using OculusLink;

    private class Segment {
        public int64 start;
        public int64 seconds;
        public string id;

        public Segment (int64 start, int64 seconds, string id) {
            this.start = start;
            this.seconds = seconds;
            this.id = id;
        }
    }

    private class Day {
        public GenericArray<Segment> segments = new GenericArray<Segment> ();
    }

    private class AppName {
        public string name;
        public string icon;

        public AppName (string name, string icon) {
            this.name = name;
            this.icon = icon;
        }
    }

    private class Front {
        public string id;
        public int64 at;

        public Front (string id) {
            this.id = id;
            at = get_monotonic_time ();
        }
    }

    public class AppUsage : Object {
        /* No app in front */
        public const string DESKTOP = "";
        /* Nothing was said about what is in front */
        public const string UNKNOWN = "?";

        private const int DAYS = 28;
        /* The window manager repeats itself every 30 seconds */
        private const int64 STALE = 90 * TimeSpan.SECOND;
        private const int64 SAVE_EVERY = 60 * TimeSpan.SECOND;
        private const string[] APPLICATION_DIRECTORIES = {
            "/usr/share/applications", "/var/lib/flatpak/exports/share/applications", "/usr/local/share/applications"
        };

        private string path;
        /* "uid/date" */
        private HashTable<string, Day> days = new HashTable<string, Day> (str_hash, str_equal);
        private HashTable<string, AppName> names = new HashTable<string, AppName> (str_hash, str_equal);
        private HashTable<uint, Front> front = new HashTable<uint, Front> (direct_hash, direct_equal);
        private int64 saved = 0;

        public AppUsage (string state_dir) {
            path = Path.build_filename (state_dir, "app-usage.json");
            load ();
        }

        private static bool printable (string text) {
            if (!text.validate () || text.length > 200) {
                return false;
            }
            unichar c;
            for (var i = 0; text.get_next_char (ref i, out c);) {
                if (c.iscntrl ()) {
                    return false;
                }
            }
            return true;
        }

        /* `id` is the app's desktop file, or "" for none; `name` is used where this computer has no such file */
        public void report (uint uid, string id, string name) {
            if (!printable (id) || !printable (name) || "/" in id || id == UNKNOWN) {
                return;
            }
            front[uid] = new Front (id);
            if (id != DESKTOP) {
                names[id] = system_name (id) ?? new AppName (name != "" ? name : id, "");
            }
        }

        /* An installed app is named by the computer's own entry, not by what the account says about it */
        private static AppName? system_name (string id) {
            if (!id.has_suffix (".desktop")) {
                return null;
            }
            foreach (unowned var directory in APPLICATION_DIRECTORIES) {
                var file = new KeyFile ();
                try {
                    file.load_from_file (Path.build_filename (directory, id), KeyFileFlags.NONE);
                    var name = file.get_locale_string ("Desktop Entry", "Name");
                    var icon = "";
                    if (file.has_key ("Desktop Entry", "Icon")) {
                        icon = file.get_string ("Desktop Entry", "Icon");
                    }
                    return new AppName (name, icon);
                } catch (GLib.Error e) {
                    // Not there
                }
            }
            return null;
        }

        /* `elapsed` seconds of screen time have just gone by for `uid` */
        public void record (uint uid, int64 elapsed) {
            if (elapsed <= 0) {
                return;
            }
            var current = front[uid];
            var id = current != null && get_monotonic_time () - current.at < STALE ? current.id : UNKNOWN;
            var now = new DateTime.now_local ();
            var key = "%u/%s".printf (uid, now.format ("%F"));
            var day = days[key];
            if (day == null) {
                day = new Day ();
                days[key] = day;
            }
            var end = now.to_unix ();
            if (day.segments.length > 0) {
                unowned var last = day.segments[day.segments.length - 1];
                // The same app without a break
                if (last.id == id && end - (last.start + last.seconds) <= elapsed + 20) {
                    last.seconds += elapsed;
                    return;
                }
            }
            day.segments.add (new Segment (end - elapsed, elapsed, id));
        }

        /* One day of an account, and which days there are to ask for. `date` "" is today. */
        public string to_json_day (uint uid, string date) {
            var today = new DateTime.now_local ().format ("%F");
            var wanted = date != "" ? date : today;
            var prefix = "%u/".printf (uid);
            var dates = new GenericArray<string> ();
            days.foreach ((key, day) => {
                if (key.has_prefix (prefix)) {
                    dates.add (key.substring (prefix.length));
                }
            });
            // Newest first
            dates.sort ((a, b) => strcmp (b, a));

            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("date").add_string_value (wanted);
            builder.set_member_name ("days").begin_array ();
            foreach (unowned var each in dates.data) {
                builder.add_string_value (each);
            }
            builder.end_array ();

            var totals = new HashTable<string, Segment> (str_hash, str_equal);
            builder.set_member_name ("timeline").begin_array ();
            var day = days[prefix + wanted];
            if (day != null) {
                foreach (unowned var segment in day.segments.data) {
                    builder.begin_object ();
                    builder.set_member_name ("start").add_int_value (segment.start);
                    builder.set_member_name ("seconds").add_int_value (segment.seconds);
                    builder.set_member_name ("id").add_string_value (segment.id);
                    builder.end_object ();
                    var total = totals[segment.id];
                    if (total == null) {
                        totals[segment.id] = new Segment (0, segment.seconds, segment.id);
                    } else {
                        total.seconds += segment.seconds;
                    }
                }
            }
            builder.end_array ();

            var sorted = new GenericArray<Segment> ();
            totals.foreach ((id, total) => sorted.add (total));
            sorted.sort ((a, b) => a.seconds == b.seconds ? 0 : a.seconds > b.seconds ? -1 : 1);
            builder.set_member_name ("apps").begin_array ();
            foreach (unowned var total in sorted.data) {
                var app = names[total.id];
                builder.begin_object ();
                builder.set_member_name ("id").add_string_value (total.id);
                builder.set_member_name ("name").add_string_value (app != null ? app.name : "");
                builder.set_member_name ("icon").add_string_value (app != null ? app.icon : "");
                builder.set_member_name ("seconds").add_int_value (total.seconds);
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        private void load () {
            var parser = new Json.Parser ();
            try {
                parser.load_from_file (path);
                var root = parser.get_root ().get_object ();
                var apps = root.get_object_member ("names");
                foreach (var id in apps.get_members ()) {
                    var app = apps.get_object_member (id);
                    names[id] = new AppName (app.get_string_member ("name"), app.get_string_member ("icon"));
                }
                var saved_days = root.get_object_member ("days");
                foreach (var key in saved_days.get_members ()) {
                    var day = new Day ();
                    foreach (var element in saved_days.get_array_member (key).get_elements ()) {
                        var fields = element.get_array ();
                        day.segments.add (new Segment (fields.get_int_element (0), fields.get_int_element (1),
                                                       fields.get_string_element (2)));
                    }
                    days[key] = day;
                }
            } catch (GLib.Error e) {
                if (!(e is FileError.NOENT)) {
                    warning ("Could not read what apps were used: %s", e.message);
                }
            }
        }

        /* Call after recording: writes at most once a minute */
        public void save () {
            if (get_monotonic_time () - saved < SAVE_EVERY) {
                return;
            }
            saved = get_monotonic_time ();

            var oldest = new DateTime.now_local ().add_days (1 - DAYS).format ("%F");
            days.foreach_remove ((key, day) => key.substring (key.index_of_char ('/') + 1) < oldest);

            var used = new GenericSet<string> (str_hash, str_equal);
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("days").begin_object ();
            days.foreach ((key, day) => {
                builder.set_member_name (key).begin_array ();
                foreach (unowned var segment in day.segments.data) {
                    builder.begin_array ();
                    builder.add_int_value (segment.start);
                    builder.add_int_value (segment.seconds);
                    builder.add_string_value (segment.id);
                    builder.end_array ();
                    used.add (segment.id);
                }
                builder.end_array ();
            });
            builder.end_object ();
            front.foreach ((uid, current) => used.add (current.id));
            names.foreach_remove ((id, app) => !used.contains (id));
            builder.set_member_name ("names").begin_object ();
            names.foreach ((id, app) => {
                builder.set_member_name (id).begin_object ();
                builder.set_member_name ("name").add_string_value (app.name);
                builder.set_member_name ("icon").add_string_value (app.icon);
                builder.end_object ();
            });
            builder.end_object ();
            builder.end_object ();
            try {
                FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            } catch (GLib.Error e) {
                warning ("Could not save what apps were used: %s", e.message);
            }
        }
    }
}
