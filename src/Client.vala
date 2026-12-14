/* The parent's side: calls to a linked (or inviting) computer. Always to an address tailscaled gave for that device. */
namespace Family {
    public class Client : Object {
        private Soup.Session session;
        /* For what takes the other computer a while to do, such as starting a desktop */
        private Soup.Session patient;

        construct {
            session = new Soup.Session () { timeout = 30 };
            // Straight to the tailnet address, whatever proxy the system uses
            session.set_proxy_resolver (null);
            patient = new Soup.Session () { timeout = 120 };
            patient.set_proxy_resolver (null);
        }

        /* Whether the device at `address` runs the family service or a relay */
        public async Json.Object get_hello (string address) throws GLib.Error {
            var host = ":" in address ? "[%s]".printf (address) : address;
            var message = new Soup.Message ("GET", "http://%s:%u/v1/hello".printf (host, PORT));
            var timeout = new Cancellable ();
            var source = Timeout.add_seconds (4, () => {
                timeout.cancel ();
                return Source.CONTINUE;
            });
            try {
                var reply = yield session.send_and_read_async (message, Priority.DEFAULT, timeout);
                var text = new StringBuilder ();
                text.append_len ((string) reply.get_data (), reply.length);
                return parse_object (text.str);
            } finally {
                Source.remove (source);
            }
        }

        public async Json.Object post (string address, string method, string body, string? secret_key) throws GLib.Error {
            string? signature;
            return parse_object (yield send (address, method, body, secret_key, null, out signature));
        }

        /* A message on its way: a computer that went to sleep a moment ago still counts as online, and whoever is
         * asking may shut down before a long wait is over. Give up quickly, so that others can hold it. */
        public async void deposit (string address, string body) throws GLib.Error {
            var timeout = new Cancellable ();
            var source = Timeout.add_seconds (6, () => {
                timeout.cancel ();
                return Source.CONTINUE;
            });
            try {
                string? signature;
                yield send (address, "deposit", body, null, timeout, out signature);
            } finally {
                Source.remove (source);
            }
        }

        private async string send (string address, string method, string body, string? secret_key,
                                   Cancellable? cancellable, out string? reply_signature) throws GLib.Error {
            var host = ":" in address ? "[%s]".printf (address) : address;
            var message = new Soup.Message ("POST", "http://%s:%u/v1/%s".printf (host, PORT, method));
            message.set_request_body_from_bytes ("application/json", new Bytes (body.data));
            if (secret_key != null) {
                message.get_request_headers ().append (SIGNATURE_HEADER, sign (body, secret_key));
            }

            Bytes reply;
            try {
                var sender = method == "desktop" || method == "view-screen" ? patient : session;
                reply = yield sender.send_and_read_async (message, Priority.DEFAULT, cancellable);
            } catch (GLib.Error e) {
                throw new Error.UNREACHABLE (_("Could not reach that computer: %s"), e.message);
            }
            var text = new StringBuilder ();
            text.append_len ((string) reply.get_data (), reply.length);
            if (message.status_code != 200) {
                throw new Error.REFUSED (_("That computer refused: %s"), str (parse_object (text.str), "error"));
            }
            reply_signature = message.get_response_headers ().get_one (SIGNATURE_HEADER);
            return text.str;
        }

        /* A signed request on an existing link; the reply has to be signed by the other side of it */
        public async Json.Object call (Link link, string address, string method, Json.Object? args = null) throws GLib.Error {
            var nonce = random_id ();
            var body = request_body (link.id, method, new DateTime.now_utc ().to_unix (), nonce, args);
            string? signature;
            var reply = yield send (address, method, body, link.my_sign_secret, null, out signature);
            if (signature == null || !verify (reply_to_sign (nonce, reply), signature, link.peer_sign_key)) {
                throw new Error.REFUSED (_("The reply did not come from the linked computer."));
            }
            return parse_object (reply);
        }
    }
}
