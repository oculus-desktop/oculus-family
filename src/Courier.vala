/* Gets sealed messages to the other computer of a link: straight to it when it is there, and left with every other
 * device that holds messages when it isn't. Also collects what others held for this one. */
namespace Family {
    using OculusLink;

    public class Courier : Object {
        private class Outgoing {
            public Envelope envelope;
            public string device;
        }

        public signal void received (Envelope envelope);

        private Tailnet tailnet;
        private Client client;
        private Gee.ArrayList<Outgoing> outbox = new Gee.ArrayList<Outgoing> ();
        private string[] relays = {};
        private int64 relays_found = 0;
        private bool busy = false;

        public Courier (Tailnet tailnet, Client client) {
            this.tailnet = tailnet;
            this.client = client;
        }

        private static int64 now () {
            return new DateTime.now_utc ().to_unix ();
        }

        public void send (Envelope envelope) {
            outbox.add (new Outgoing () { envelope = envelope, device = envelope.to });
            deliver.begin ();
        }

        /* The peers that will hold a message; asked again every few minutes */
        private async string[] find_relays (Gee.ArrayList<Peer> peers) {
            if (now () - relays_found < 300) {
                return relays;
            }
            string[] found = {};
            foreach (var peer in peers) {
                if (!peer.online || peer.ip == "") {
                    continue;
                }
                try {
                    var reply = yield client.get_hello (peer.ip);
                    if (str (reply, "service") == "oculus-family" && reply.has_member ("relay")
                        && reply.get_boolean_member ("relay")) {
                        found += peer.ip;
                    }
                } catch (GLib.Error e) {
                    debug ("%s does not hold messages: %s", peer.name, e.message);
                }
            }
            relays = found;
            relays_found = now ();
            return relays;
        }

        private async Gee.ArrayList<Peer> peers () throws GLib.Error {
            Peer self;
            string[] ips;
            string state;
            return yield tailnet.status (out self, out ips, out state);
        }

        /* Sends what is waiting to go. Kept until its recipient takes it directly, or it expires. */
        public async void deliver () {
            if (busy) {
                return;
            }
            busy = true;
            try {
                var all = yield peers ();
                for (var i = 0; i < outbox.size; i++) {
                    var item = outbox[i];
                    if (item.envelope.expires <= now ()) {
                        outbox.remove_at (i--);
                        continue;
                    }
                    Peer? target = null;
                    foreach (var peer in all) {
                        if (peer.id == item.device) {
                            target = peer;
                        }
                    }
                    var body = item.envelope.to_text ();
                    if (target != null && target.online) {
                        try {
                            yield client.deposit (target.ip, body);
                            outbox.remove_at (i--);
                            continue;
                        } catch (GLib.Error e) {
                            debug ("Could not reach %s: %s", target.name, e.message);
                        }
                    }
                    foreach (unowned var relay in yield find_relays (all)) {
                        if (target == null || relay != target.ip) {
                            try {
                                yield client.deposit (relay, body);
                            } catch (GLib.Error e) {
                                debug ("%s", e.message);
                            }
                        }
                    }
                }
            } catch (GLib.Error e) {
                debug ("Nothing sent: %s", e.message);
            }
            busy = false;
        }

        /* Takes what other devices held for this one */
        public async void collect () {
            try {
                var all = yield peers ();
                foreach (unowned var relay in yield find_relays (all)) {
                    try {
                        var reply = yield client.post (relay, "collect", "{}", null);
                        var builder = new Json.Builder ();
                        builder.begin_object ().set_member_name ("ids").begin_array ();
                        var count = 0;
                        foreach (var element in reply.get_array_member ("messages").get_elements ()) {
                            var envelope = Envelope.read (element.get_object (), now ());
                            builder.add_string_value (envelope.id);
                            count++;
                            received (envelope);
                        }
                        builder.end_array ().end_object ();
                        if (count > 0) {
                            yield client.post (relay, "ack", to_json (builder.get_root ()), null);
                        }
                    } catch (GLib.Error e) {
                        debug ("%s", e.message);
                    }
                }
            } catch (GLib.Error e) {
                debug ("Nothing collected: %s", e.message);
            }
        }
    }
}
