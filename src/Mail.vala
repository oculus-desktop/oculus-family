/* Messages that other devices may carry: sealed to the recipient with the link's keys, so that whoever holds one can
 * neither read it nor make one up. A mailbox keeps those addressed to devices that are away. */
namespace Family {
    public const int64 MESSAGE_LIFETIME = 24 * 3600;
    public const int MAX_MESSAGE = 16 * 1024;

    public class Envelope : Object {
        public string id { get; set; default = ""; }
        /* Stable node ID of the device it is for */
        public string to { get; set; default = ""; }
        public string link { get; set; default = ""; }
        public string nonce { get; set; default = ""; }
        public string sealed_text { get; set; default = ""; }
        public int64 expires { get; set; default = 0; }

        public static Envelope seal (string payload, string to, string link, string peer_box_key, string my_box_secret,
                                     int64 now) throws Error {
            var key = Base64.decode (peer_box_key);
            var secret = Base64.decode (my_box_secret);
            if (key.length != Sodium.BOX_PUBLIC_BYTES || secret.length != Sodium.BOX_SECRET_BYTES) {
                throw new Error.INVALID ("Bad encryption key");
            }
            var nonce = new uint8[Sodium.BOX_NONCE_BYTES];
            Sodium.random_bytes (nonce);
            var output = new uint8[payload.length + Sodium.BOX_MAC_BYTES];
            if (Sodium.box (output, payload.data, nonce, key, secret) != 0) {
                throw new Error.FAILED ("Could not encrypt");
            }
            return new Envelope () {
                id = random_id (), to = to, link = link, nonce = Base64.encode (nonce),
                sealed_text = Base64.encode (output), expires = now + MESSAGE_LIFETIME
            };
        }

        /* The payload, or an error unless the holder of the other key of this link made it */
        public string open (string peer_box_key, string my_box_secret) throws Error {
            var key = Base64.decode (peer_box_key);
            var secret = Base64.decode (my_box_secret);
            var input = Base64.decode (sealed_text);
            var bytes = Base64.decode (nonce);
            if (key.length != Sodium.BOX_PUBLIC_BYTES || secret.length != Sodium.BOX_SECRET_BYTES
                || bytes.length != Sodium.BOX_NONCE_BYTES || input.length <= Sodium.BOX_MAC_BYTES) {
                throw new Error.INVALID ("Bad message");
            }
            var output = new uint8[input.length - Sodium.BOX_MAC_BYTES + 1];
            if (Sodium.box_open (output, input, bytes, key, secret) != 0) {
                throw new Error.REFUSED ("The message was not sealed for this link");
            }
            output[output.length - 1] = 0;
            return ((string) output).dup ();
        }

        public void write (Json.Builder builder) {
            builder.begin_object ();
            builder.set_member_name ("id").add_string_value (id);
            builder.set_member_name ("to").add_string_value (to);
            builder.set_member_name ("link").add_string_value (link);
            builder.set_member_name ("nonce").add_string_value (nonce);
            builder.set_member_name ("box").add_string_value (sealed_text);
            builder.set_member_name ("expires").add_int_value (expires);
            builder.end_object ();
        }

        public string to_text () {
            var builder = new Json.Builder ();
            write (builder);
            return to_json (builder.get_root ());
        }

        public static Envelope read (Json.Object object, int64 now) throws Error {
            var envelope = new Envelope () {
                id = str (object, "id"), to = str (object, "to"), link = str (object, "link"),
                nonce = str (object, "nonce"), sealed_text = str (object, "box"), expires = num (object, "expires")
            };
            if (envelope.id.length < 16 || envelope.id.length > 64 || envelope.to == "" || envelope.to.length > 64
                || envelope.link.length > 64 || envelope.nonce.length > 64
                || envelope.sealed_text.length > MAX_MESSAGE) {
                throw new Error.INVALID ("Bad message");
            }
            // Nothing is kept longer than a day, whatever the sender says
            if (envelope.expires <= now || envelope.expires > now + MESSAGE_LIFETIME + MAX_CLOCK_SKEW) {
                throw new Error.REFUSED ("The message has expired, or the two clocks disagree");
            }
            return envelope;
        }
    }

    /* Messages held for other devices. Limits stop it being used to fill a disk. */
    public class Mailbox : Object {
        public const int MAX_MESSAGES = 200;
        public const int MAX_PER_SENDER = 40;

        private class Held {
            public Envelope envelope;
            public string sender;
        }

        public string path { get; construct; }
        private Gee.ArrayList<Held> held = new Gee.ArrayList<Held> ();

        public Mailbox (string path) {
            Object (path: path);
        }

        public int size {
            get { return held.size; }
        }

        public void load (int64 now) {
            held.clear ();
            try {
                if (!FileUtils.test (path, FileTest.EXISTS)) {
                    return;
                }
                string contents;
                FileUtils.get_contents (path, out contents);
                foreach (var element in parse_object (contents).get_array_member ("messages").get_elements ()) {
                    var object = element.get_object ();
                    held.add (new Held () {
                        envelope = Envelope.read (object.get_object_member ("message"), now),
                        sender = str (object, "sender")
                    });
                }
            } catch (GLib.Error e) {
                warning ("Could not read the held messages: %s", e.message);
            }
        }

        private void save () {
            var builder = new Json.Builder ();
            builder.begin_object ().set_member_name ("messages").begin_array ();
            foreach (var item in held) {
                builder.begin_object ();
                builder.set_member_name ("sender").add_string_value (item.sender);
                builder.set_member_name ("message");
                item.envelope.write (builder);
                builder.end_object ();
            }
            builder.end_array ().end_object ();
            try {
                FileUtils.set_contents_full (path, to_json (builder.get_root ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            } catch (FileError e) {
                warning ("Could not keep the messages: %s", e.message);
            }
        }

        public void expire (int64 now) {
            var changed = false;
            for (var i = held.size - 1; i >= 0; i--) {
                if (held[i].envelope.expires <= now) {
                    held.remove_at (i);
                    changed = true;
                }
            }
            if (changed) {
                save ();
            }
        }

        public void put (Envelope envelope, string sender, int64 now) throws Error {
            expire (now);
            var from_sender = 0;
            foreach (var item in held) {
                if (item.envelope.id == envelope.id && item.envelope.to == envelope.to) {
                    return;
                }
                if (item.sender == sender) {
                    from_sender++;
                }
            }
            if (held.size >= MAX_MESSAGES || from_sender >= MAX_PER_SENDER) {
                throw new Error.REFUSED ("Too many messages are being held");
            }
            held.add (new Held () { envelope = envelope, sender = sender });
            save ();
        }

        /* What is waiting for `device`, which tailscaled says is the one asking */
        public string collect (string device) {
            var builder = new Json.Builder ();
            builder.begin_object ().set_member_name ("messages").begin_array ();
            foreach (var item in held) {
                if (item.envelope.to == device) {
                    item.envelope.write (builder);
                }
            }
            builder.end_array ().end_object ();
            return to_json (builder.get_root ());
        }

        public void acknowledge (string device, string[] ids) {
            var changed = false;
            for (var i = held.size - 1; i >= 0; i--) {
                if (held[i].envelope.to == device && held[i].envelope.id in ids) {
                    held.remove_at (i);
                    changed = true;
                }
            }
            if (changed) {
                save ();
            }
        }
    }

    public string hello (bool relay) {
        var builder = new Json.Builder ();
        builder.begin_object ();
        builder.set_member_name ("service").add_string_value ("oculus-family");
        builder.set_member_name ("version").add_int_value (PROTOCOL_VERSION);
        builder.set_member_name ("relay").add_boolean_value (relay);
        builder.end_object ();
        return to_json (builder.get_root ());
    }
}
