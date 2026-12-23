/* The applications one account can start, for choosing which to block. The desktop files of the system are read
 * here; the account's own Flatpaks are asked for as that account, so that root never reads files it controls. */
namespace Family {
    using OculusLink;

    public class Apps : Object {
        private const string[] DIRECTORIES = {
            "/var/lib/flatpak/exports/share/applications", "/usr/local/share/applications", "/usr/share/applications"
        };

        /* Where an application puts its own icon, the size a list shows best first */
        private const string[] ICON_SHARES = { "/var/lib/flatpak/exports/share", "/usr/local/share", "/usr/share" };
        private const string[] ICON_PLACES = {
            "icons/hicolor/64x64/apps/%s.png", "icons/hicolor/128x128/apps/%s.png", "icons/hicolor/scalable/apps/%s.svg",
            "icons/hicolor/48x48/apps/%s.png", "icons/hicolor/256x256/apps/%s.png", "icons/hicolor/512x512/apps/%s.png",
            "pixmaps/%s.png", "pixmaps/%s.svg"
        };
        private const size_t MAX_IMAGE = 256 * 1024;

        public static async void list (Json.Builder builder, string user, string home) {
            var seen = new HashTable<string, bool> (str_hash, str_equal);
            var refs = new HashTable<string, string> (str_hash, str_equal);
            foreach (unowned var line in (yield lines ({ "flatpak", "list", "--system", "--app",
                                                        "--columns=application,ref" }))) {
                var fields = line.split ("\t");
                if (fields.length == 2) {
                    refs[fields[0]] = "app/" + fields[1];
                }
            }

            builder.begin_array ();
            foreach (unowned var directory in DIRECTORIES) {
                try {
                    var dir = Dir.open (directory);
                    unowned string? name;
                    while ((name = dir.read_name ()) != null) {
                        if (name.has_suffix (".desktop") && !seen.contains (name)) {
                            seen[name] = true;
                            add (builder, Path.build_filename (directory, name), name, refs);
                        }
                    }
                } catch (FileError e) {
                    debug ("%s", e.message);
                }
            }

            foreach (unowned var line in (yield lines ({ "runuser", "-u", user, "--", "env", "HOME=" + home, "flatpak",
                                                        "list", "--user", "--app", "--columns=ref,name,description" }))) {
                var fields = line.split ("\t");
                if (fields.length >= 2) {
                    var id = fields[0].split ("/")[0];
                    append (builder, id + ".desktop", fields[1], fields.length > 2 ? fields[2] : "", id,
                            "app/" + fields[0], "",
                            yield users_icon (user, home, ".local/share/flatpak/exports/share/icons/hicolor", id));
                }
            }

            unowned var entry = Posix.getpwnam (user);
            if (entry != null) {
                var android = AndroidApps.of ((uint) entry.pw_uid);
                for (var i = 0; i < android.length; i++) {
                    var app = android[i];
                    append (builder, "waydroid." + app.package + ".desktop", app.name, _("Android app"), "",
                            AndroidApps.PREFIX + app.package, "",
                            yield android_icon (user, home, app.package));
                }
            }
            builder.end_array ();
        }

        private static async string[] lines (string[] command) {
            var program = command[0];
            try {
                var process = new Subprocess.newv (command, SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_SILENCE);
                string output;
                yield process.communicate_utf8_async (null, null, out output, null);
                return process.get_successful () ? output.strip ().split ("\n") : new string[0];
            } catch (GLib.Error e) {
                debug ("Could not run %s: %s", program, e.message);
                return new string[0];
            }
        }

        private static string value (KeyFile file, string key) {
            try {
                return file.get_locale_string ("Desktop Entry", key);
            } catch (KeyFileError e) {
                return "";
            }
        }

        private static void add (Json.Builder builder, string path, string name, HashTable<string, string> refs) {
            var file = new KeyFile ();
            try {
                file.load_from_file (path, KeyFileFlags.NONE);
            } catch (GLib.Error e) {
                return;
            }
            var only = value (file, "OnlyShowIn");
            if (value (file, "Type") != "Application" || value (file, "NoDisplay") == "true"
                || value (file, "Hidden") == "true" || (only != "" && !("Pantheon" in only.split (";")))
                || "Pantheon" in value (file, "NotShowIn").split (";")) {
                return;
            }

            var flatpak = value (file, "X-Flatpak");
            var app_ref = flatpak != "" ? refs[flatpak] : null;
            var program = "";
            if (flatpak == "") {
                try {
                    string[] argv;
                    Shell.parse_argv (value (file, "Exec"), out argv);
                    program = Path.is_absolute (argv[0]) ? argv[0] : Environment.find_program_in_path (argv[0]) ?? "";
                } catch (ShellError e) {
                    return;
                }
            }
            if (app_ref != null || program != "") {
                append (builder, name, value (file, "Name"), value (file, "Comment"), value (file, "Icon"),
                        app_ref ?? "", program, icon_data (value (file, "Icon")));
            }
        }

        /* A file's contents for the other computer, or "" if it is missing or too big to send */
        public static string image_data (string path) {
            Posix.Stat info;
            if (Posix.stat (path, out info) != 0 || !Posix.S_ISREG (info.st_mode) || info.st_size > MAX_IMAGE) {
                return "";
            }
            try {
                uint8[] data;
                FileUtils.get_data (path, out data);
                return Base64.encode (data);
            } catch (FileError e) {
                return "";
            }
        }

        /* The icon the application came with, for a computer that doesn't have it. Theme icons are left out. Only
         * the system's own directories are read, whatever a desktop file or a link in them says. */
        private static string icon_data (string icon) {
            if (icon == "") {
                return "";
            }
            string[] candidates = {};
            if (Path.is_absolute (icon)) {
                candidates += icon;
            } else if (!("/" in icon)) {
                foreach (unowned var place in ICON_PLACES) {
                    foreach (unowned var share in ICON_SHARES) {
                        candidates += Path.build_filename (share, place.printf (icon));
                    }
                }
            }
            foreach (unowned var candidate in candidates) {
                var real = Posix.realpath (candidate);
                if (real != null && (real.has_prefix ("/usr/share/") || real.has_prefix ("/usr/local/share/")
                                     || real.has_prefix ("/var/lib/flatpak/"))) {
                    var data = image_data (real);
                    if (data != "") {
                        return data;
                    }
                }
            }
            return "";
        }

        /* The icon of an account's own Flatpak */
        private static async string users_icon (string user, string home, string directory, string id) {
            foreach (unowned var size in new string[] { "64x64", "128x128" }) {
                var data = yield users_png (user, Path.build_filename (home, directory, size, "apps", id + ".png"));
                if (data != "") {
                    return data;
                }
            }
            return "";
        }

        /* Waydroid leaves each app's icon in the account's Android folder */
        private static async string android_icon (string user, string home, string package) {
            return yield users_png (user, Path.build_filename (home, ".local/share/waydroid/data/icons",
                                                               package + ".png"));
        }

        /* A picture from the account's own folder, read as that account. PNG only: the account controls the file. */
        private static async string users_png (string user, string path) {
            try {
                var process = new Subprocess.newv (
                    { "runuser", "-u", user, "--", "head", "-c", (MAX_IMAGE + 1).to_string (), path },
                    SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_SILENCE);
                Bytes? output;
                yield process.communicate_async (null, null, out output, null);
                if (process.get_successful () && output != null && output.get_size () <= MAX_IMAGE
                    && output.get_size () > 8 && Memory.cmp (output.get_data (), "\x89PNG", 4) == 0) {
                    return Base64.encode (output.get_data ());
                }
            } catch (GLib.Error e) {
                debug ("No icon at %s: %s", path, e.message);
            }
            return "";
        }

        private static void append (Json.Builder builder, string id, string name, string description, string icon,
                                    string app_ref, string program, string image) {
            builder.begin_object ();
            builder.set_member_name ("id").add_string_value (id);
            builder.set_member_name ("name").add_string_value (name);
            builder.set_member_name ("description").add_string_value (description);
            builder.set_member_name ("icon").add_string_value (icon);
            builder.set_member_name ("ref").add_string_value (app_ref);
            builder.set_member_name ("path").add_string_value (program);
            builder.set_member_name ("image").add_string_value (image);
            builder.end_object ();
        }
    }
}
