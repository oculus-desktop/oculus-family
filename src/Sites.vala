/* Why a website is blocked, worked out the way the resolver decides it (the patched nss-malcontent): an entry covers
 * its subdomains, the most specific one wins, and at the same level allowing beats blocking. */
namespace Family {
    using OculusLink;

    public class Category : Object {
        public string id { get; set; default = ""; }
        public string name { get; set; default = ""; }
        public string url { get; set; default = ""; }
    }

    /* The block lists we offer (filter-lists.json) */
    public class Catalog : Object {
        public Gee.ArrayList<Category> categories = new Gee.ArrayList<Category> ();

        public void load (string path) throws GLib.Error {
            string contents;
            FileUtils.get_contents (path, out contents);
            var root = parse_object (contents);
            categories.clear ();
            var objects = new GenericArray<Json.Object> ();
            foreach (var element in root.get_array_member ("lists").get_elements ()) {
                objects.add (element.get_object ());
            }
            objects.add (root.get_object_member ("always_block"));
            foreach (var object in objects.data) {
                categories.add (new Category () { id = str (object, "id"), name = str (object, "name"), url = str (object, "url") });
            }
        }

        public Category? find (string id) {
            foreach (var category in categories) {
                if (category.id == id) {
                    return category;
                }
            }
            return null;
        }
    }

    public class SiteRules : Object {
        /* Lower case, without a trailing dot; "" for something that isn't a host name */
        public static string normalize (string host) {
            var name = host.strip ().ascii_down ();
            if (name.has_suffix (".")) {
                name = name.substring (0, name.length - 1);
            }
            return name.length <= 253 && Regex.match_simple ("^[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?(\\.[a-z0-9_]([a-z0-9_-]*[a-z0-9_])?)*$", name) ? name : "";
        }

        /* The host, then each parent domain that has a dot */
        public static string[] levels (string host) {
            string[] levels = { host };
            var rest = host;
            int dot;
            while ((dot = rest.index_of_char ('.')) >= 0) {
                rest = rest.substring (dot + 1);
                if (rest.index_of_char ('.') < 0) {
                    break;
                }
                levels += rest;
            }
            return levels;
        }

        /* The name under which malcontent-webd keeps its copy of a list (g_dbus_escape_object_path) */
        public static string cache_name (string url) {
            var name = new StringBuilder ();
            foreach (var byte in url.data) {
                if (((char) byte).isalnum ()) {
                    name.append_c ((char) byte);
                } else {
                    name.append_printf ("_%02x", byte);
                }
            }
            return name.str;
        }

        /* Whether a list file (one domain per line, # comments) names the domain */
        public static bool list_contains (char* contents, size_t length, string domain) {
            size_t wanted = domain.length;
            size_t start = 0;
            for (size_t i = 0; i <= length; i++) {
                if (i < length && contents[i] != '\n') {
                    continue;
                }
                var line = i - start;
                if (line > 0 && contents[i - 1] == '\r') {
                    line--;
                }
                if (line == wanted && Memory.cmp (contents + start, domain, wanted) == 0) {
                    return true;
                }
                start = i + 1;
            }
            return false;
        }
    }
}
