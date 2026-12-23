/* oculus-family-relay: holds family requests and answers for devices that are away, and does nothing else. No
 * accounts, no keys, no policy. For a home server or NAS that is on the tailnet; also the container image. */
namespace Family {
    using OculusLink;

    private Mailbox mailbox;
    private Tailnet tailnet;

    private static int64 now () {
        return new DateTime.now_utc ().to_unix ();
    }

    private async string answer (string path, string method, string address, string body) throws GLib.Error {
        var peer = yield tailnet.whois (address);
        if (method == "GET" && path == "/v1/hello") {
            return hello (true);
        }
        if (method != "POST") {
            throw new LinkError.INVALID ("Unknown request");
        }
        switch (path) {
            case "/v1/deposit":
                mailbox.put (Envelope.read (parse_object (body), now ()), peer.id, now ());
                return "{}";
            case "/v1/collect":
                mailbox.expire (now ());
                return mailbox.collect (peer.id);
            case "/v1/ack":
                mailbox.acknowledge (peer.id, strings (parse_object (body), "ids"));
                return "{}";
            default:
                throw new LinkError.REFUSED ("This device only holds messages");
        }
    }

    private static void handle (Soup.Server server, Soup.ServerMessage request, string path,
                                HashTable<string, string>? query) {
        var remote = request.get_remote_address () as InetSocketAddress;
        if (remote == null) {
            request.set_status (403, null);
            return;
        }
        if (request.get_request_body ().length > 4 * MAX_MESSAGE) {
            request.set_status (413, null);
            return;
        }
        var body = (string) request.get_request_body ().flatten ().get_data ();
        request.pause ();
        answer.begin (path, request.get_method (), remote.address.to_string (), body ?? "", (obj, res) => {
            uint status = 200;
            string reply;
            try {
                reply = answer.end (res);
            } catch (GLib.Error e) {
                status = 403;
                var builder = new Json.Builder ();
                builder.begin_object ().set_member_name ("error").add_string_value (e.message).end_object ();
                reply = to_json (builder.get_root ());
            }
            request.set_status (status, null);
            request.set_response ("application/json", Soup.MemoryUse.COPY, reply.data);
            request.unpause ();
        });
    }

    /* Waits for Tailscale, then listens on its addresses only */
    private async void start (string directory) {
        DirUtils.create_with_parents (directory, 0700);
        mailbox = new Mailbox (Path.build_filename (directory, "mailbox.json"));
        mailbox.load (now ());
        tailnet = new Tailnet ();
        string[] addresses = {};
        while (true) {
            try {
                Peer self;
                string state;
                yield tailnet.status (out self, out addresses, out state);
            } catch (GLib.Error e) {
                message ("Waiting for Tailscale: %s", e.message);
            }
            if (addresses.length > 0) {
                break;
            }
            Timeout.add_seconds (5, start.callback);
            yield;
        }
        var server = new Soup.Server ("server-header", "oculus-family");
        server.add_handler ("/v1", handle);
        try {
            foreach (unowned var address in addresses) {
                server.listen (new InetSocketAddress.from_string (address, PORT), 0);
                message ("Holding family requests on %s port %u", address, PORT);
            }
            var port = int.parse (Environment.get_variable ("OCULUS_FAMILY_FORWARD_PORT") ?? "0");
            if (port > 0 && port <= uint16.MAX) {
                listen_forwarded (server, (uint16) port);
            }
        } catch (GLib.Error e) {
            critical ("Could not listen: %s", e.message);
            Process.exit (1);
        }
        serving = server;
    }

    private static Soup.Server? serving = null;
    private static SocketService? forwarded = null;

    /* For `tailscale serve`, which a Tailscale Service goes through: it connects from this machine and says who it is
     * forwarding for in a PROXY protocol (version 1) line. Only on loopback, and only when asked for: whoever can
     * connect here is believed about their address. */
    private static void listen_forwarded (Soup.Server server, uint16 port) throws GLib.Error {
        forwarded = new SocketService ();
        var local = new InetSocketAddress.from_string ("127.0.0.1", port);
        SocketAddress effective;
        forwarded.add_address (local, SocketType.STREAM, SocketProtocol.TCP, null, out effective);
        forwarded.incoming.connect ((connection) => {
            accept_forwarded.begin (server, connection);
            return true;
        });
        forwarded.start ();
        message ("Taking forwarded connections on 127.0.0.1 port %u", port);
    }

    private static async void accept_forwarded (Soup.Server server, SocketConnection connection) {
        try {
            connection.socket.timeout = 10;
            // A byte at a time: what follows the line belongs to the HTTP server
            var line = new StringBuilder ();
            var one = new uint8[1];
            while (!line.str.has_suffix ("\r\n")) {
                if (line.len > 107 || (yield connection.input_stream.read_async (one)) != 1) {
                    throw new LinkError.INVALID ("No PROXY line");
                }
                line.append_c ((char) one[0]);
            }
            var fields = line.str.strip ().split (" ");
            if (fields.length != 6 || fields[0] != "PROXY" || (fields[1] != "TCP4" && fields[1] != "TCP6")) {
                throw new LinkError.INVALID ("Not a PROXY line");
            }
            var from = new InetSocketAddress.from_string (fields[2], (uint) int.parse (fields[4]));
            if (from == null) {
                throw new LinkError.INVALID ("Not an address");
            }
            connection.socket.timeout = 0;
            server.accept_iostream (connection, connection.get_local_address (), from);
        } catch (GLib.Error e) {
            debug ("Refused a forwarded connection: %s", e.message);
            try {
                connection.close ();
            } catch (GLib.Error close_error) {
                debug ("%s", close_error.message);
            }
        }
    }

    public static int main (string[] args) {
        var directory = Environment.get_variable ("STATE_DIRECTORY") ?? "/var/lib/oculus-family-relay";
        start.begin (directory);
        var loop = new MainLoop ();
        // A container's first process gets no default handling of these: without this it has to be killed
        foreach (var signum in new int[] { ProcessSignal.INT, ProcessSignal.TERM }) {
            Unix.signal_add (signum, () => {
                loop.quit ();
                return Source.REMOVE;
            });
        }
        loop.run ();
        return 0;
    }
}
