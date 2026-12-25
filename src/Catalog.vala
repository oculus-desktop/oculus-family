/* What this computer's own app catalog (AppStream, as Flatpak downloads it) says about an app a child asks for */
namespace Family {
    using OculusLink;

    public class CatalogEntry : Object {
        public static string appstream_dir = "/var/lib/flatpak/appstream";
        /* Small enough to travel in a sealed message */
        private const size_t MAX_ICON = 20 * 1024;

        public string age = "";
        public string over = "";
        public string icon = "";
        /* "web" for an app that can get round the account's website filter (a browser with its own DNS settings), else "".
         * Set by the Oculus remote in the app's AppStream data. */
        public string warning = "";
        /* What the app may do outside its sandbox (Family.Access), "" for nothing */
        public string access = "";

        /* `remote` and `app_ref` are already known to be plain names. Anything not found is left empty. */
        public CatalogEntry (string remote, string app_ref, Mct.AppFilter? filter) {
            var parts = app_ref.split ("/");
            // An OCI remote keeps its catalog one level higher than an OSTree one
            var directory = Path.build_filename (appstream_dir, remote, parts[2]);
            var active = Path.build_filename (directory, "active");
            if (FileUtils.test (active, FileTest.IS_DIR)) {
                directory = active;
            }
            var file = File.new_for_path (Path.build_filename (directory, "appstream.xml.gz"));
            if (!file.query_exists ()) {
                return;
            }
            try {
                var metadata = new AppStream.Metadata ();
                metadata.set_format_style (AppStream.FormatStyle.CATALOG);
                metadata.parse_file (file, AppStream.FormatKind.XML);
                var components = metadata.get_components ();
                for (var i = 0; i < components.get_size (); i++) {
                    unowned var component = components.index_safe (i);
                    unowned var bundle = component.get_bundle (AppStream.BundleKind.FLATPAK);
                    if (bundle == null || bundle.get_id () != app_ref) {
                        continue;
                    }
                    rate (component, filter);
                    warning = component.get_custom_value ("com.oculusdesktop.bypasses-parental-controls") ?? "";
                    access = component.get_custom_value (Access.APPSTREAM_KEY) ?? "";
                    if (access.length > Access.MAX_LENGTH) {
                        access = Access.untranslated (access);
                    }
                    if (access.length > Access.MAX_LENGTH) {
                        access = Access.UNLISTED;
                    }
                    foreach (var name in new string[] { component.get_id (), parts[1] }) {
                        read_icon (Path.build_filename (directory, "icons", "64x64", name + ".png"));
                    }
                    return;
                }
            } catch (GLib.Error e) {
                debug ("No app catalog: %s", e.message);
            }
        }

        private void rate (AppStream.Component component, Mct.AppFilter? filter) {
            unowned var rating = component.get_content_rating ("oars-1.1") ?? component.get_content_rating ("oars-1.0");
            if (rating == null) {
                return;
            }
            age = rating.get_minimum_age ().to_string ();
            if (filter == null) {
                return;
            }
            // The test Flatpak makes: any one thing stronger than the account allows
            foreach (unowned var id in rating.get_rating_ids ()) {
                var allowed = filter.get_oars_value (id);
                if (allowed != Mct.AppFilterOarsValue.UNKNOWN && (int) rating.get_value (id) > (int) allowed) {
                    over = "true";
                }
            }
        }

        private void read_icon (string path) {
            if (icon != "" || Path.get_basename (path).has_prefix (".")) {
                return;
            }
            try {
                uint8[] data;
                FileUtils.get_data (path, out data);
                if (data.length <= MAX_ICON) {
                    icon = Base64.encode (data);
                }
            } catch (FileError e) {
                debug ("%s", e.message);
            }
        }
    }
}
