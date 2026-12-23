/* The Android apps of an account, as the Android service (oculus-android) keeps them: root writes the list from what
 * Android answers, so the account can't hide an app from its parent. An app is "android/<package>" in the account's
 * blocked list, and "android-install/<package>" once a parent agreed that it may be installed. */
namespace Family {
    using OculusLink;

    public class AndroidApps : Object {
        public const string PREFIX = "android/";
        public const string APPROVED = "android-install/";
        public const string DIRECTORY = "/var/lib/waydroid/oculus";
        private const int MAX_NAME = 80;

        public class App : Object {
            public string package { get; set; default = ""; }
            public string name { get; set; default = ""; }
        }

        public static bool valid (string package) {
            return package.length <= 255
                && /\A[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+\z/.match (package);
        }

        /* A name the app, or whoever asks, chose: one line, and not long */
        public static string clean_name (string name) {
            var result = new StringBuilder ();
            unichar c = 0;
            for (var i = 0; name.validate () && name.get_next_char (ref i, out c) && result.str.char_count () < MAX_NAME;) {
                var type = c.type ();
                // Nothing that breaks the line or turns the text around
                if (type != UnicodeType.CONTROL && type != UnicodeType.FORMAT && type != UnicodeType.LINE_SEPARATOR
                    && type != UnicodeType.PARAGRAPH_SEPARATOR) {
                    result.append_unichar (c);
                }
            }
            return result.str.strip ();
        }

        public static GenericArray<App> parse (string json) {
            var apps = new GenericArray<App> ();
            try {
                var parser = new Json.Parser ();
                parser.load_from_data (json);
                var root = parser.get_root ();
                if (root == null || root.get_node_type () != Json.NodeType.ARRAY) {
                    return apps;
                }
                foreach (var element in root.get_array ().get_elements ()) {
                    if (element.get_node_type () != Json.NodeType.OBJECT) {
                        continue;
                    }
                    var object = element.get_object ();
                    var package = object.get_string_member_with_default ("package", "");
                    if (!valid (package)) {
                        continue;
                    }
                    var name = clean_name (object.get_string_member_with_default ("name", ""));
                    apps.add (new App () { package = package, name = name != "" ? name : package });
                }
            } catch (GLib.Error e) {
                debug ("No list of Android apps: %s", e.message);
            }
            return apps;
        }

        public static GenericArray<App> of (uint uid) {
            try {
                string contents;
                FileUtils.get_contents (Path.build_filename (DIRECTORY, "apps-%u.json".printf (uid)), out contents);
                return parse (contents);
            } catch (FileError e) {
                return new GenericArray<App> ();
            }
        }
    }
}
