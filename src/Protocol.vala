/* What the two sides of a link say to each other: JSON bodies over HTTP on the tailnet, signed with the link's
 * keys. tailscaled says which device is talking; the signature says it is the linked person's service on it. */
namespace Family {
    public const uint16 PORT = 47632;
    public const int PROTOCOL_VERSION = 1;
    public const string SIGNATURE_HEADER = "X-Oculus-Signature";
    /* How far apart the two clocks may be, and so how long a nonce has to be remembered */
    public const int64 MAX_CLOCK_SKEW = 300;

    public errordomain Error {
        REFUSED,
        INVALID,
        UNREACHABLE,
        FAILED
    }

    public class KeyPair : Object {
        public string public_key { get; construct; }
        public string secret_key { get; construct; }

        public KeyPair (string public_key, string secret_key) {
            Object (public_key: public_key, secret_key: secret_key);
        }

        public static KeyPair signing () {
            var public_key = new uint8[Sodium.SIGN_PUBLIC_BYTES];
            var secret_key = new uint8[Sodium.SIGN_SECRET_BYTES];
            Sodium.sign_keypair (public_key, secret_key);
            return new KeyPair (Base64.encode (public_key), Base64.encode (secret_key));
        }

        /* For sealing messages that other devices carry; unused until requests are relayed. */
        public static KeyPair sealing () {
            var public_key = new uint8[Sodium.BOX_PUBLIC_BYTES];
            var secret_key = new uint8[Sodium.BOX_SECRET_BYTES];
            Sodium.box_keypair (public_key, secret_key);
            return new KeyPair (Base64.encode (public_key), Base64.encode (secret_key));
        }
    }

    public string sign (string body, string secret_key) throws Error {
        var key = Base64.decode (secret_key);
        if (key.length != Sodium.SIGN_SECRET_BYTES) {
            throw new Error.INVALID ("Bad signing key");
        }
        var signature = new uint8[Sodium.SIGNATURE_BYTES];
        Sodium.sign_detached (signature, null, body.data, key);
        return Base64.encode (signature);
    }

    public bool verify (string body, string signature, string public_key) {
        var key = Base64.decode (public_key);
        var bytes = Base64.decode (signature);
        if (key.length != Sodium.SIGN_PUBLIC_BYTES || bytes.length != Sodium.SIGNATURE_BYTES) {
            return false;
        }
        return Sodium.sign_verify_detached (bytes, body.data, key) == 0;
    }

    public string random_id () {
        var bytes = new uint8[16];
        Sodium.random_bytes (bytes);
        var id = new StringBuilder ();
        foreach (var b in bytes) {
            id.append_printf ("%02x", b);
        }
        return id.str;
    }

    /* A reply is signed together with the nonce it answers, so that it can't be made up or played again */
    public string reply_to_sign (string nonce, string reply) {
        return nonce + "\n" + reply;
    }

    /* A signed request's body: which link, which method, when, a nonce so that it works once, and what it asks. */
    public string request_body (string link_id, string method, int64 now, string nonce, Json.Object? args = null) {
        var builder = new Json.Builder ();
        builder.begin_object ();
        builder.set_member_name ("link").add_string_value (link_id);
        builder.set_member_name ("method").add_string_value (method);
        builder.set_member_name ("time").add_int_value (now);
        builder.set_member_name ("nonce").add_string_value (nonce);
        if (args != null) {
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (args);
            builder.set_member_name ("args").add_value (node);
        }
        builder.end_object ();
        return to_json (builder.get_root ());
    }

    /* Nonces seen within the clock window, so a captured request can't be sent again. */
    public class ReplayGuard : Object {
        private HashTable<string, int64?> seen = new HashTable<string, int64?> (str_hash, str_equal);

        /* Throws unless the request is recent and new. Call only after the signature has been checked. */
        public void check (string link_id, string nonce, int64 time, int64 now) throws Error {
            if ((now - time).abs () > MAX_CLOCK_SKEW) {
                throw new Error.REFUSED ("The request is too old, or the two clocks disagree");
            }
            seen.foreach_remove ((key, expires) => expires < now);
            var key = link_id + "/" + nonce;
            if (nonce.length < 16 || seen.contains (key)) {
                throw new Error.REFUSED ("The request was already used");
            }
            seen[key] = time + MAX_CLOCK_SKEW + 1;
        }
    }

    public string to_json (Json.Node root) {
        var generator = new Json.Generator ();
        generator.root = root;
        return generator.to_data (null);
    }

    public Json.Object parse_object (string text) throws Error {
        var parser = new Json.Parser ();
        try {
            parser.load_from_data (text);
        } catch (GLib.Error e) {
            throw new Error.INVALID ("Not JSON: %s", e.message);
        }
        var root = parser.get_root ();
        if (root == null || root.get_node_type () != Json.NodeType.OBJECT) {
            throw new Error.INVALID ("Not a JSON object");
        }
        return root.dup_object ();
    }

    public string str (Json.Object object, string member) {
        var node = object.get_member (member);
        return node != null && node.get_value_type () == typeof (string) ? node.get_string () : "";
    }

    public int64 num (Json.Object object, string member) {
        var node = object.get_member (member);
        return node != null && node.get_value_type () == typeof (int64) ? node.get_int () : 0;
    }

    public string[] strings (Json.Object object, string member) {
        string[] values = {};
        var node = object.get_member (member);
        if (node != null && node.get_node_type () == Json.NodeType.ARRAY) {
            foreach (var element in node.get_array ().get_elements ()) {
                if (element.get_value_type () == typeof (string)) {
                    values += element.get_string ();
                }
            }
        }
        return values;
    }
}
