/* What tailscaled knows: this device, its peers, and who is at the other end of a connection. */
namespace Family {
    public class Peer : Object {
        public string id { get; set; default = ""; }
        public string name { get; set; default = ""; }
        public string dns_name { get; set; default = ""; }
        public string os { get; set; default = ""; }
        public string user { get; set; default = ""; }
        public string ip { get; set; default = ""; }
        public bool online { get; set; default = false; }
        /* When its sign-in runs out (0: never, or not said), and whether it has */
        public int64 key_expiry { get; set; default = 0; }
        public bool key_expired { get; set; default = false; }
    }

    public class Tailnet : Object {
        public async string run (string[] args) throws GLib.Error {
            string[] command = { "tailscale" };
            foreach (unowned var arg in args) {
                command += arg;
            }
            var process = new Subprocess.newv (command, SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_PIPE);
            string? output, errors;
            yield process.communicate_utf8_async (null, null, out output, out errors);
            if (!process.get_successful ()) {
                throw new Error.FAILED ("tailscale %s: %s", command[1], (errors ?? "").strip ());
            }
            return output ?? "";
        }

        /* This device and its peers. `self_ips` is empty while Tailscale isn't connected. */
        public async Gee.ArrayList<Peer> status (out Peer self, out string[] self_ips, out string state) throws GLib.Error {
            var root = parse_object (yield run ({ "status", "--json" }));
            state = str (root, "BackendState");
            var users = root.has_member ("User") && !root.get_null_member ("User") ? root.get_object_member ("User") : null;

            self = new Peer ();
            self_ips = {};
            if (root.has_member ("Self") && !root.get_null_member ("Self")) {
                var node = root.get_object_member ("Self");
                self = peer (node, users);
                if (state == "Running") {
                    self_ips = strings (node, "TailscaleIPs");
                }
            }

            var peers = new Gee.ArrayList<Peer> ();
            if (root.has_member ("Peer") && !root.get_null_member ("Peer")) {
                var map = root.get_object_member ("Peer");
                foreach (var key in map.get_members ()) {
                    peers.add (peer (map.get_object_member (key), users));
                }
            }
            peers.sort ((a, b) => strcmp (a.name.down (), b.name.down ()));
            return peers;
        }

        private static Peer peer (Json.Object node, Json.Object? users) {
            var ips = strings (node, "TailscaleIPs");
            var dns_name = str (node, "DNSName");
            var result = new Peer () {
                id = str (node, "ID"),
                name = str (node, "HostName"),
                dns_name = dns_name.has_suffix (".") ? dns_name[0:-1] : dns_name,
                os = str (node, "OS"),
                ip = ips.length > 0 ? ips[0] : "",
                online = node.has_member ("Online") && node.get_boolean_member ("Online")
            };
            var expiry = str (node, "KeyExpiry");
            var expires = expiry != "" ? new DateTime.from_iso8601 (expiry, null) : null;
            if (expires != null) {
                result.key_expiry = expires.to_unix ();
            }
            result.key_expired = node.has_member ("Expired") && node.get_boolean_member ("Expired");
            var user_id = num (node, "UserID").to_string ();
            if (users != null && users.has_member (user_id)) {
                result.user = str (users.get_object_member (user_id), "LoginName");
            }
            return result;
        }

        /* The device and Tailscale user behind an address. Refuses anything that isn't on the tailnet. */
        public async Peer whois (string address) throws GLib.Error {
            var root = parse_object (yield run ({ "whois", "--json", address }));
            if (!root.has_member ("Node") || !root.has_member ("UserProfile")) {
                throw new Error.REFUSED ("Unknown device");
            }
            var node = root.get_object_member ("Node");
            var peer = new Peer () {
                id = str (node, "StableID"),
                name = str (node, "ComputedName"),
                user = str (root.get_object_member ("UserProfile"), "LoginName")
            };
            if (peer.id == "" || peer.user == "") {
                throw new Error.REFUSED ("Unknown device");
            }
            return peer;
        }
    }
}
