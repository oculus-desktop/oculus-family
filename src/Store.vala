/* The links and invitations this computer knows about, in one root-only file. */
namespace Family {
    using OculusLink;

    /* One side of a pairing. On the child's computer `parent` is true and `account` is the remote administrator
     * account made for that parent; on the parent's, `owner_uid` is the local user the device belongs to. */
    public class Link : Object {
        public string id { get; set; default = ""; }
        public bool parent { get; set; default = false; }
        /* The other device, as tailscaled names it (stable node ID), its name and its Tailscale user */
        public string device_id { get; set; default = ""; }
        public string device_name { get; set; default = ""; }
        public string tailnet_user { get; set; default = ""; }
        public string person { get; set; default = ""; }
        public string account { get; set; default = ""; }
        /* The supervised local accounts, on the child's computer */
        public string[] users = {};
        public int owner_uid { get; set; default = -1; }
        public string my_sign_public { get; set; default = ""; }
        public string my_sign_secret { get; set; default = ""; }
        public string my_box_public { get; set; default = ""; }
        public string my_box_secret { get; set; default = ""; }
        public string peer_sign_key { get; set; default = ""; }
        public string peer_box_key { get; set; default = ""; }
        public int64 created { get; set; default = 0; }
        public int64 last_seen { get; set; default = 0; }

        private const string[] STRINGS = {
            "id", "device-id", "device-name", "tailnet-user", "person", "account", "my-sign-public", "my-sign-secret",
            "my-box-public", "my-box-secret", "peer-sign-key", "peer-box-key"
        };

        public void save (Json.Builder builder) {
            builder.begin_object ();
            foreach (unowned var name in STRINGS) {
                var value = Value (typeof (string));
                get_property (name, ref value);
                builder.set_member_name (name).add_string_value (value.get_string ());
            }
            builder.set_member_name ("parent").add_boolean_value (parent);
            builder.set_member_name ("owner-uid").add_int_value (owner_uid);
            builder.set_member_name ("created").add_int_value (created);
            builder.set_member_name ("last-seen").add_int_value (last_seen);
            builder.set_member_name ("users").begin_array ();
            foreach (unowned var user in users) {
                builder.add_string_value (user);
            }
            builder.end_array ();
            builder.end_object ();
        }

        public static Link load (Json.Object object) {
            var link = new Link ();
            foreach (unowned var name in STRINGS) {
                link.set_property (name, str (object, name));
            }
            link.parent = object.has_member ("parent") && object.get_boolean_member ("parent");
            link.owner_uid = (int) num (object, "owner-uid");
            link.created = num (object, "created");
            link.last_seen = num (object, "last-seen");
            link.users = strings (object, "users");
            return link;
        }
    }

    /* A parent's device this computer is waiting for. Only that device can take it up, once. */
    public class Invitation : Object {
        public string device_id { get; set; default = ""; }
        public string device_name { get; set; default = ""; }
        public string tailnet_user { get; set; default = ""; }
        public string[] users = {};
        public int64 expires { get; set; default = 0; }
    }

    public class Store : Object {
        public const int64 INVITATION_LIFETIME = 24 * 3600;

        public string path { get; construct; }
        public Gee.ArrayList<Link> links = new Gee.ArrayList<Link> ();
        public Gee.ArrayList<Invitation> invitations = new Gee.ArrayList<Invitation> ();

        public Store (string path) {
            Object (path: path);
        }

        public void load () throws GLib.Error {
            links.clear ();
            invitations.clear ();
            if (!FileUtils.test (path, FileTest.EXISTS)) {
                return;
            }
            string contents;
            FileUtils.get_contents (path, out contents);
            var root = parse_object (contents);
            if (root.has_member ("links")) {
                foreach (var element in root.get_array_member ("links").get_elements ()) {
                    links.add (Link.load (element.get_object ()));
                }
            }
            if (root.has_member ("invitations")) {
                foreach (var element in root.get_array_member ("invitations").get_elements ()) {
                    var object = element.get_object ();
                    var invitation = new Invitation () {
                        device_id = str (object, "device-id"),
                        device_name = str (object, "device-name"),
                        tailnet_user = str (object, "tailnet-user"),
                        expires = num (object, "expires")
                    };
                    invitation.users = strings (object, "users");
                    invitations.add (invitation);
                }
            }
        }

        public void save () throws GLib.Error {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("links").begin_array ();
            foreach (var link in links) {
                link.save (builder);
            }
            builder.end_array ();
            builder.set_member_name ("invitations").begin_array ();
            foreach (var invitation in invitations) {
                builder.begin_object ();
                builder.set_member_name ("device-id").add_string_value (invitation.device_id);
                builder.set_member_name ("device-name").add_string_value (invitation.device_name);
                builder.set_member_name ("tailnet-user").add_string_value (invitation.tailnet_user);
                builder.set_member_name ("expires").add_int_value (invitation.expires);
                builder.set_member_name ("users").begin_array ();
                foreach (unowned var user in invitation.users) {
                    builder.add_string_value (user);
                }
                builder.end_array ();
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            // Written whole and renamed, never readable by others: it holds the keys
            FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                         FileSetContentsFlags.CONSISTENT, 0600);
        }

        public bool expire_invitations (int64 now) {
            var removed = false;
            for (var i = invitations.size - 1; i >= 0; i--) {
                if (invitations[i].expires <= now) {
                    invitations.remove_at (i);
                    removed = true;
                }
            }
            return removed;
        }

        public Invitation? invitation_for (string device_id, int64 now) {
            foreach (var invitation in invitations) {
                if (invitation.device_id == device_id && invitation.expires > now) {
                    return invitation;
                }
            }
            return null;
        }

        public Link? find (string id) {
            foreach (var link in links) {
                if (link.id == id) {
                    return link;
                }
            }
            return null;
        }

        /* Whether this computer is managed by a parent */
        public bool managed () {
            foreach (var link in links) {
                if (link.parent) {
                    return true;
                }
            }
            return false;
        }
    }
}
