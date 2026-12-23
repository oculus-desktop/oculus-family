/* Requests for a parent's permission, on both sides: asked here, or received here to be answered. */
namespace Family {
    using OculusLink;

    public class Request : Object {
        /* The link it travels on */
        public string id { get; set; default = ""; }
        /* Shared by the copies of one request sent to several parents */
        public string group { get; set; default = ""; }
        public string link { get; set; default = ""; }
        /* Received here, to be answered; otherwise asked here */
        public bool incoming { get; set; default = false; }
        /* Who asked: the account, and its full name */
        public string user { get; set; default = ""; }
        public string person { get; set; default = ""; }
        /* "prompt" completes a password prompt, "install" installs an app */
        public string kind { get; set; default = "prompt"; }
        public string action { get; set; default = ""; }
        public string message { get; set; default = ""; }
        /* The exact command, or the app and where it comes from */
        public string detail { get; set; default = ""; }
        /* For an install: the youngest age the app is rated for ("" if unrated), "true" if that is above the limit
         * set for the account, and its icon as a base64 PNG. From the computer's own app catalog. */
        public string age { get; set; default = ""; }
        public string over { get; set; default = ""; }
        public string icon { get; set; default = ""; }
        /* For an install: "web" if the app can get round the account's website filter */
        public string warning { get; set; default = ""; }
        /* For an install: what the app may do outside its sandbox, as Family.Access reads it; "" for nothing */
        public string access { get; set; default = ""; }
        /* For an install of an app that is already there: "yes" for a newer version with more access, "allow" for
         * someone else's use of it, else "" */
        public string upgrade { get; set; default = ""; }
        /* waiting, approved, declined, done, failed */
        public string state { get; set; default = "waiting"; }
        /* The local user concerned: who asked, or who is to answer */
        public int uid { get; set; default = -1; }
        public int64 created { get; set; default = 0; }
        public int64 expires { get; set; default = 0; }

        private const string[] STRINGS = {
            "id", "group", "link", "user", "person", "kind", "action", "message", "detail", "state", "age", "over",
            "icon", "warning", "access", "upgrade"
        };

        public void write (Json.Builder builder) {
            builder.begin_object ();
            foreach (unowned var name in STRINGS) {
                var value = Value (typeof (string));
                get_property (name, ref value);
                builder.set_member_name (name).add_string_value (value.get_string ());
            }
            builder.set_member_name ("incoming").add_boolean_value (incoming);
            builder.set_member_name ("uid").add_int_value (uid);
            builder.set_member_name ("created").add_int_value (created);
            builder.set_member_name ("expires").add_int_value (expires);
            builder.end_object ();
        }

        public static Request read (Json.Object object) {
            var request = new Request ();
            foreach (unowned var name in STRINGS) {
                request.set_property (name, str (object, name));
            }
            request.incoming = object.has_member ("incoming") && object.get_boolean_member ("incoming");
            request.uid = (int) num (object, "uid");
            request.created = num (object, "created");
            request.expires = num (object, "expires");
            return request;
        }
    }

    /* Permission given after the prompt had closed: good once, for the same thing, for an hour */
    public class Grant : Object {
        public const int64 LIFETIME = 3600;

        public int uid { get; set; default = -1; }
        public string key { get; set; default = ""; }
        public string link { get; set; default = ""; }
        public int64 expires { get; set; default = 0; }

        public static string key_for (string action, string message, string detail) {
            return Checksum.compute_for_string (ChecksumType.SHA256, "%s\n%s\n%s".printf (action, message, detail));
        }
    }

    public class RequestStore : Object {
        public const int MAX_REQUESTS = 50;

        public string path { get; construct; }
        public Gee.ArrayList<Request> requests = new Gee.ArrayList<Request> ();
        public Gee.ArrayList<Grant> grants = new Gee.ArrayList<Grant> ();

        public RequestStore (string path) {
            Object (path: path);
        }

        public void load () {
            try {
                if (!FileUtils.test (path, FileTest.EXISTS)) {
                    return;
                }
                string contents;
                FileUtils.get_contents (path, out contents);
                var root = parse_object (contents);
                foreach (var element in root.get_array_member ("requests").get_elements ()) {
                    requests.add (Request.read (element.get_object ()));
                }
                foreach (var element in root.get_array_member ("grants").get_elements ()) {
                    var object = element.get_object ();
                    grants.add (new Grant () {
                        uid = (int) num (object, "uid"), key = str (object, "key"), link = str (object, "link"),
                        expires = num (object, "expires")
                    });
                }
            } catch (GLib.Error e) {
                warning ("Could not read the requests: %s", e.message);
            }
        }

        public void save () {
            var builder = new Json.Builder ();
            builder.begin_object ().set_member_name ("requests").begin_array ();
            foreach (var request in requests) {
                request.write (builder);
            }
            builder.end_array ().set_member_name ("grants").begin_array ();
            foreach (var grant in grants) {
                builder.begin_object ();
                builder.set_member_name ("uid").add_int_value (grant.uid);
                builder.set_member_name ("key").add_string_value (grant.key);
                builder.set_member_name ("link").add_string_value (grant.link);
                builder.set_member_name ("expires").add_int_value (grant.expires);
                builder.end_object ();
            }
            builder.end_array ().end_object ();
            try {
                FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            } catch (FileError e) {
                warning ("Could not keep the requests: %s", e.message);
            }
        }

        public Request? find (string id, bool incoming) {
            foreach (var request in requests) {
                if (request.id == id && request.incoming == incoming) {
                    return request;
                }
            }
            return null;
        }

        public bool add (Request request) {
            if (requests.size >= MAX_REQUESTS) {
                // The oldest answered one makes room
                for (var i = 0; i < requests.size; i++) {
                    if (requests[i].state != "waiting") {
                        requests.remove_at (i);
                        break;
                    }
                }
                if (requests.size >= MAX_REQUESTS) {
                    return false;
                }
            }
            requests.add (request);
            return true;
        }

        /* Uses up a grant for this, if there is one */
        public Grant? take_grant (int uid, string key, int64 now) {
            for (var i = 0; i < grants.size; i++) {
                var grant = grants[i];
                if (grant.uid == uid && grant.key == key && grant.expires > now) {
                    grants.remove_at (i);
                    return grant;
                }
            }
            return null;
        }

        public bool expire (int64 now) {
            var changed = false;
            for (var i = requests.size - 1; i >= 0; i--) {
                if (requests[i].expires <= now) {
                    requests.remove_at (i);
                    changed = true;
                }
            }
            for (var i = grants.size - 1; i >= 0; i--) {
                if (grants[i].expires <= now) {
                    grants.remove_at (i);
                    changed = true;
                }
            }
            return changed;
        }

        public void forget_link (string link) {
            for (var i = requests.size - 1; i >= 0; i--) {
                if (requests[i].link == link) {
                    requests.remove_at (i);
                }
            }
            for (var i = grants.size - 1; i >= 0; i--) {
                if (grants[i].link == link) {
                    grants.remove_at (i);
                }
            }
        }
    }
}
