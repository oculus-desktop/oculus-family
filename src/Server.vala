/* An HTTP server on the Tailscale address only, open while there is a link or an invitation, or to hold messages. */
namespace Family {
    using OculusLink;

    public class Server : Object {
        private const size_t MAX_BODY = 64 * 1024;

        private Daemon daemon;
        private Tailnet tailnet;
        private ReplayGuard replays = new ReplayGuard ();
        private Soup.Server? server = null;
        private string listening = "";

        public Server (Daemon daemon, Tailnet tailnet) {
            this.daemon = daemon;
            this.tailnet = tailnet;
        }

        /* Listens on `addresses`, or not at all when the list is empty. Called again when they change. */
        public void listen (string[] addresses) {
            var wanted = string.joinv (" ", addresses);
            if (wanted == listening) {
                return;
            }
            if (server != null) {
                server.disconnect ();
                server = null;
            }
            listening = "";
            if (addresses.length == 0) {
                return;
            }

            var next = new Soup.Server ("server-header", "oculus-family");
            next.add_handler ("/v1", handle);
            var bound = false;
            foreach (unowned var address in addresses) {
                try {
                    next.listen (new InetSocketAddress.from_string (address, PORT), 0);
                    bound = true;
                } catch (GLib.Error e) {
                    warning ("Could not listen on %s: %s", address, e.message);
                }
            }
            if (bound) {
                server = next;
                listening = wanted;
            }
        }

        private void handle (Soup.Server source, Soup.ServerMessage request, string path,
                             HashTable<string, string>? query) {
            var remote = request.get_remote_address () as InetSocketAddress;
            if (remote == null) {
                request.set_status (403, null);
                return;
            }
            if (request.get_request_body ().length > MAX_BODY) {
                request.set_status (413, null);
                return;
            }
            var body = (string) request.get_request_body ().flatten ().get_data ();
            var signature = request.get_request_headers ().get_one (SIGNATURE_HEADER) ?? "";

            request.pause ();
            answer.begin (path, request.get_method (), remote.address.to_string (), body ?? "", signature, (obj, res) => {
                uint status = 200;
                string reply;
                try {
                    string? key;
                    string nonce;
                    reply = answer.end (res, out key, out nonce);
                    if (key != null) {
                        request.get_response_headers ().append (SIGNATURE_HEADER, sign (reply_to_sign (nonce, reply), key));
                    }
                } catch (GLib.Error e) {
                    status = (e is LinkError.INVALID) ? 400 : 403;
                    var builder = new Json.Builder ();
                    builder.begin_object ().set_member_name ("error").add_string_value (e.message).end_object ();
                    reply = to_json (builder.get_root ());
                    message ("Refused %s from %s: %s", path, remote.address.to_string (), e.message);
                }
                request.set_status (status, null);
                request.set_response ("application/json", Soup.MemoryUse.COPY, reply.data);
                request.unpause ();
            });
        }

        /* `reply_key` is the key to sign the reply with, once the request has proved to be a link's */
        private async string answer (string path, string method, string address, string body, string signature,
                                     out string? reply_key, out string nonce) throws GLib.Error {
            reply_key = null;
            nonce = "";
            // Every caller has to be a device on the tailnet, whatever it asks
            var peer = yield tailnet.whois (address);

            if (method == "GET" && path == "/v1/hello") {
                return hello (daemon.asking.relaying);
            }
            if (method != "POST") {
                throw new LinkError.INVALID ("Unknown request");
            }
            // Sealed messages: the recipient proves who sent them, so the carrier is only limited, not trusted
            var now = new DateTime.now_utc ().to_unix ();
            switch (path) {
                case "/v1/deposit":
                    yield daemon.asking.deposit (Envelope.read (parse_object (body), now), peer.id);
                    return "{}";
                case "/v1/collect":
                    daemon.asking.mailbox.expire (now);
                    return daemon.asking.mailbox.collect (peer.id);
                case "/v1/ack":
                    daemon.asking.mailbox.acknowledge (peer.id, strings (parse_object (body), "ids"));
                    return "{}";
            }
            if (path == "/v1/link") {
                return yield daemon.accept_link (peer, parse_object (body));
            }

            var request = parse_object (body);
            var link = daemon.store.find (str (request, "link"));
            // The link's own device, signing with the link's key, once
            if (link == null || !link.parent || link.device_id != peer.id || link.tailnet_user != peer.user
                || !verify (body, signature, link.peer_sign_key)) {
                throw new LinkError.REFUSED ("Not linked");
            }
            replays.check (link.id, str (request, "nonce"), num (request, "time"), new DateTime.now_utc ().to_unix ());
            if (path != "/v1/" + str (request, "method")) {
                throw new LinkError.REFUSED ("The request is for something else");
            }
            reply_key = link.my_sign_secret;
            nonce = str (request, "nonce");
            var args = request.has_member ("args") && request.get_member ("args").get_node_type () == Json.NodeType.OBJECT
                ? request.get_object_member ("args") : new Json.Object ();

            switch (path) {
                case "/v1/status":
                    return yield daemon.remote_status (link);
                case "/v1/policy":
                    return yield daemon.remote_policy (link, str (args, "user"));
                case "/v1/app-usage":
                    return daemon.remote_app_usage (link, str (args, "user"), str (args, "date"));
                case "/v1/activity":
                    return daemon.remote_activity (link, str (args, "user"), str (args, "date"));
                case "/v1/view-screen":
                    return yield daemon.remote_view_screen (link, str (args, "user"), address);
                case "/v1/desktop":
                    return yield daemon.remote_desktop (link, address);
                case "/v1/set-policy":
                    return yield daemon.remote_set_policy (link, args);
                case "/v1/unlink":
                    yield daemon.drop_parent (link);
                    return "{}";
                default:
                    throw new LinkError.INVALID ("Unknown request");
            }
        }
    }
}
