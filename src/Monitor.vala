/* Learns of pending password prompts from polkitd itself, by watching the system bus: what an application in the
 * child's session says it is asking for is not to be trusted. */
namespace Family {
    using OculusLink;

    public class Prompt : Object {
        public string cookie { get; set; default = ""; }
        public string action { get; set; default = ""; }
        public string message { get; set; default = ""; }
        /* The command line, or the app's ref and origin; only from a privileged caller */
        public string detail { get; set; default = ""; }
        /* The user whose session is being asked */
        public int uid { get; set; default = -1; }
        /* The accounts polkit would accept */
        public int[] identities = {};
        public int64 seen { get; set; default = 0; }
    }

    public class Monitor : Object {
        private const string AUTHORITY = "org.freedesktop.PolicyKit1.Authority";
        private const string AGENT = "org.freedesktop.PolicyKit1.AuthenticationAgent";

        /* What a privileged caller told polkitd about its request */
        private class Check {
            public uint pid;
            public string action;
            public string detail;
        }

        public signal void prompted (Prompt prompt);

        private DBusConnection system;
        private DBusConnection? monitor = null;
        private string polkit_owner = "";
        private GenericArray<Check> checks = new GenericArray<Check> ();
        public HashTable<string, Prompt> prompts = new HashTable<string, Prompt> (str_hash, str_equal);

        public async void start (DBusConnection system) throws GLib.Error {
            this.system = system;
            // Started on demand: it has to be there to have an owner
            yield system.call ("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
                               "org.freedesktop.DBus.Peer", "Ping", null, null, DBusCallFlags.NONE, -1);
            polkit_owner = owner ();
            system.signal_subscribe ("org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                                     "/org/freedesktop/DBus", "org.freedesktop.PolicyKit1", DBusSignalFlags.NONE,
                                     () => polkit_owner = owner ());

            var address = BusType.SYSTEM.get_address_sync ();
            monitor = yield new DBusConnection.for_address (
                address, DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION);
            monitor.add_filter (filter);
            string[] rules = {
                "type='method_call',interface='%s'".printf (AGENT),
                "type='method_call',interface='%s',member='CheckAuthorization'".printf (AUTHORITY),
                "type='method_call',interface='%s',member='AuthenticationAgentResponse2'".printf (AUTHORITY)
            };
            yield monitor.call ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus.Monitoring",
                                "BecomeMonitor", new Variant.tuple ({ rules, new Variant.uint32 (0) }), null,
                                DBusCallFlags.NONE, -1);
        }

        private string owner () {
            try {
                var reply = system.call_sync ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                              "GetNameOwner", new Variant ("(s)", "org.freedesktop.PolicyKit1"),
                                              new VariantType ("(s)"), DBusCallFlags.NONE, -1);
                return reply.get_child_value (0).get_string ();
            } catch (GLib.Error e) {
                return "";
            }
        }

        private uint connection_number (string method, string name) {
            try {
                var reply = system.call_sync ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                              method, new Variant ("(s)", name), new VariantType ("(u)"),
                                              DBusCallFlags.NONE, -1);
                return reply.get_child_value (0).get_uint32 ();
            } catch (GLib.Error e) {
                return uint.MAX;
            }
        }

        /* Runs on GDBus's thread: everything seen is handled on the main loop, in the order it came */
        private DBusMessage? filter (DBusConnection connection, owned DBusMessage message, bool incoming) {
            if (!incoming) {
                return message;
            }
            var type = message.get_message_type ();
            if (type == DBusMessageType.METHOD_RETURN || type == DBusMessageType.ERROR) {
                return message;
            }
            var member = message.get_member ();
            var sender = message.get_sender ();
            var destination = message.get_destination ();
            var body = message.get_body ();
            Idle.add (() => {
                handle (member, sender, destination, body);
                return Source.REMOVE;
            });
            // A monitor may not answer anything
            return null;
        }

        private void handle (string? member, string? sender, string? destination, Variant? body) {
            if (member == null || sender == null || body == null) {
                return;
            }
            if (member == "CheckAuthorization" && body.check_format_string ("((sa{sv})sa{ss}us)", false)) {
                note_check (sender, body);
            } else if (member == "BeginAuthentication" && sender == polkit_owner && destination != null
                       && body.check_format_string ("(sssa{ss}sa(sa{sv}))", false)) {
                note_prompt (destination, body);
            } else if (member == "CancelAuthentication" && sender == polkit_owner
                       && body.check_format_string ("(s)", false)) {
                prompts.remove (body.get_child_value (0).get_string ());
            } else if (member == "AuthenticationAgentResponse2" && body.n_children () == 3
                       && connection_number ("GetConnectionUnixUser", sender) == 0) {
                prompts.remove (body.get_child_value (1).get_string ());
            }
        }

        private void note_check (string sender, Variant body) {
            var action = body.get_child_value (1).get_string ();
            var details = body.get_child_value (2);
            // Anyone can make this call, claiming anything: only root's word counts (pkexec, Flatpak's helper)
            if (details.n_children () == 0 || connection_number ("GetConnectionUnixUser", sender) != 0) {
                return;
            }
            var found = new HashTable<string, string> (str_hash, str_equal);
            for (size_t i = 0; i < details.n_children (); i++) {
                var entry = details.get_child_value (i);
                found[entry.get_child_value (0).get_string ()] = entry.get_child_value (1).get_string ();
            }
            var detail = "";
            if ("command_line" in found) {
                detail = found["command_line"];
            } else if ("ref" in found) {
                detail = "origin" in found ? "%s (%s)".printf (found["ref"], found["origin"]) : found["ref"];
            } else if ("unit" in found) {
                detail = "%s %s".printf (found["verb"] ?? "", found["unit"]).strip ();
            }
            var check = new Check ();
            check.pid = connection_number ("GetConnectionUnixProcessID", sender);
            check.action = action;
            check.detail = detail;
            checks.add (check);
            if (checks.length > 40) {
                checks.remove_index (0);
            }
        }

        private void note_prompt (string agent, Variant body) {
            var details = body.get_child_value (3);
            uint caller = 0;
            for (size_t i = 0; i < details.n_children (); i++) {
                var entry = details.get_child_value (i);
                if (entry.get_child_value (0).get_string () == "polkit.caller-pid") {
                    caller = (uint) uint64.parse (entry.get_child_value (1).get_string ());
                }
            }
            var prompt = new Prompt () {
                action = body.get_child_value (0).get_string (),
                message = body.get_child_value (1).get_string (),
                cookie = body.get_child_value (4).get_string (),
                uid = (int) connection_number ("GetConnectionUnixUser", agent),
                seen = new DateTime.now_utc ().to_unix ()
            };
            for (var i = checks.length - 1; i >= 0; i--) {
                if (checks[i].pid == caller && checks[i].action == prompt.action) {
                    prompt.detail = checks[i].detail;
                    checks.remove_index (i);
                    break;
                }
            }
            var identities = body.get_child_value (5);
            int[] accepted = {};
            for (size_t i = 0; i < identities.n_children (); i++) {
                var identity = identities.get_child_value (i);
                if (identity.get_child_value (0).get_string () != "unix-user") {
                    continue;
                }
                var uid = identity.get_child_value (1).lookup_value ("uid", VariantType.UINT32);
                if (uid != null) {
                    accepted += (int) uid.get_uint32 ();
                }
            }
            prompt.identities = accepted;
            prompts.foreach_remove ((cookie, old) => old.seen < prompt.seen - 900);
            prompts[prompt.cookie] = prompt;
            prompted (prompt);
        }
    }
}
