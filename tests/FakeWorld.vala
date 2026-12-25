/* Everything around the service, faked: the programs it runs (on PATH), and the system bus with the services it
 * calls, on a private bus. Each call made to either is remembered. */
using Family;
using OculusLink;

[CCode (cname = "fake_guard_blocked")]
extern unowned string guard_blocked ();
[CCode (cname = "fake_guard_refuse")]
extern void guard_refuse (uint uid, string path);

const string PROGRAMS = """#!/bin/sh
name=${0##*/}
echo "$name $*" >> "$FAKE_DIR/log"
if [ -e "$FAKE_DIR/fail-$name" ]; then echo "$name broke" >&2; exit 1; fi
case $name in
    tailscale)
        case $1 in
            status) cat "$FAKE_DIR/status.json" ;;
            whois) cat "$FAKE_DIR/whois.json" ;;
            debug) cat "$FAKE_DIR/prefs.json" ;;
        esac ;;
    flatpak)
        case "$1 $2" in
            "list --system") cat "$FAKE_DIR/flatpak-system" 2>/dev/null ;;
            "list --user") cat "$FAKE_DIR/flatpak-user" 2>/dev/null ;;
            "remote-ls --system") cat "$FAKE_DIR/remote-ls" 2>/dev/null ;;
        esac ;;
    getent) cat "$FAKE_DIR/passwd-list" ;;
    chpasswd) cat >> "$FAKE_DIR/chpasswd.in" ;;
    id) cat "$FAKE_DIR/groups" ;;
    systemctl) [ "$1" != is-active ] || [ ! -e "$FAKE_DIR/tailscaled-stopped" ] ;;
    runuser) HOME="$FAKE_DIR/home-$2"; export HOME; shift 3; exec "$@" ;;
    dbus-run-session) shift; exec "$@" ;;
esac
""";

/* A system bus where one connection answers for every service */
public class FakeBus : Object {
    private DBusConnection connection;
    private Mutex mutex;
    private StringBuilder calls = new StringBuilder ();
    private HashTable<string, Variant> properties = new HashTable<string, Variant> (str_hash, str_equal);
    public bool authorize = true;
    /* Errors to answer with, by method name */
    public HashTable<string, string> errors = new HashTable<string, string> (str_hash, str_equal);
    public Variant sessions;
    public HashTable<string, Variant> session_properties = new HashTable<string, Variant> (str_hash, str_equal);
    public string review = "";
    public string pairing_reply = "{}";

    public FakeBus (string address) throws GLib.Error {
        connection = new DBusConnection.for_address_sync (
            address, DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION);
        sessions = new Variant.parsed ("@a(susso) []");
        connection.add_filter (filter);
        foreach (unowned var name in new string[] {
            "org.freedesktop.Accounts", "org.freedesktop.PolicyKit1", "org.freedesktop.login1",
            "org.freedesktop.systemd1", "org.freedesktop.MalcontentWeb1", "com.oculusdesktop.AppServices",
            "com.oculusdesktop.PairingD1"
        }) {
            connection.call_sync ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                  "RequestName", new Variant ("(su)", name, 0), null, DBusCallFlags.NONE, -1);
        }
    }

    public string unique_name {
        get { return connection.unique_name; }
    }

    public void set_property_value (uint uid, string iface, string name, Variant value) {
        mutex.lock ();
        properties["%u %s %s".printf (uid, iface, name)] = value;
        mutex.unlock ();
    }

    public Variant? get_property_value (uint uid, string iface, string name) {
        mutex.lock ();
        var value = properties["%u %s %s".printf (uid, iface, name)];
        mutex.unlock ();
        return value;
    }

    public string log () {
        mutex.lock ();
        var text = calls.str;
        mutex.unlock ();
        return text;
    }

    public void clear_log () {
        mutex.lock ();
        calls.truncate (0);
        mutex.unlock ();
    }

    /* As polkitd does when a program in a session asks for a password */
    public void begin_authentication (string agent, string action, string message, string cookie, uint caller_pid,
                                      uint identity) throws GLib.Error {
        var details = new VariantBuilder (new VariantType ("a{ss}"));
        details.add ("{ss}", "polkit.caller-pid", caller_pid.to_string ());
        var user = new VariantBuilder (VariantType.VARDICT);
        user.add ("{sv}", "uid", new Variant.uint32 (identity));
        var identities = new VariantBuilder (new VariantType ("a(sa{sv})"));
        identities.add_value (new Variant.tuple ({ new Variant.string ("unix-user"), user.end () }));
        var call = new DBusMessage.method_call (agent, "/agent", "org.freedesktop.PolicyKit1.AuthenticationAgent",
                                                "BeginAuthentication");
        call.set_body (new Variant.tuple ({
            new Variant.string (action), new Variant.string (message), new Variant.string ("icon"), details.end (),
            new Variant.string (cookie), identities.end ()
        }));
        call.set_flags (DBusMessageFlags.NO_REPLY_EXPECTED);
        connection.send_message (call, DBusSendMessageFlags.NONE, null);
    }

    public void cancel_authentication (string agent, string cookie) throws GLib.Error {
        var call = new DBusMessage.method_call (agent, "/agent", "org.freedesktop.PolicyKit1.AuthenticationAgent",
                                                "CancelAuthentication");
        call.set_body (new Variant ("(s)", cookie));
        call.set_flags (DBusMessageFlags.NO_REPLY_EXPECTED);
        connection.send_message (call, DBusSendMessageFlags.NONE, null);
    }

    private DBusMessage? filter (DBusConnection source, owned DBusMessage message, bool incoming) {
        if (!incoming || message.get_message_type () != DBusMessageType.METHOD_CALL
            || message.get_interface () == "org.freedesktop.DBus.Peer") {
            return message;
        }
        mutex.lock ();
        var member = message.get_member ();
        var body = message.get_body () ?? new Variant.tuple ({});
        calls.append_printf ("%s %s %s\n", member, message.get_path (), body.print (false));
        DBusMessage reply;
        try {
            if (member in errors) {
                reply = new DBusMessage.method_error_literal (message, errors[member], "made to fail");
            } else {
                reply = new DBusMessage.method_reply (message);
                var result = answer (message.get_path (), member, body);
                if (result != null) {
                    reply.set_body (result);
                }
            }
            source.send_message (reply, DBusSendMessageFlags.NONE, null);
        } catch (GLib.Error e) {
            warning ("Fake bus: %s", e.message);
        }
        mutex.unlock ();
        return null;
    }

    /* As accountsservice does, so that the service looks again */
    private void announce_change (string path, Variant body) {
        var changed = new VariantBuilder (VariantType.VARDICT);
        changed.add ("{sv}", body.get_child_value (1).get_string (), body.get_child_value (2).get_variant ());
        try {
            connection.emit_signal (null, path, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                                    new Variant.tuple ({ body.get_child_value (0), changed.end (),
                                                         new Variant.strv ({}) }));
        } catch (GLib.Error e) {
            warning ("Fake bus: %s", e.message);
        }
    }

    private static Variant one (Variant value) {
        return new Variant.tuple ({ value });
    }

    private static Variant? defaults (string iface) {
        switch (iface) {
            case "com.endlessm.ParentalControls.AppFilter":
                return new Mct.AppFilterBuilder ().end ().serialize ();
            case "com.endlessm.ParentalControls.SessionLimits":
                return new Mct.SessionLimitsBuilder ().end ().serialize ();
            case "org.freedesktop.Malcontent.WebFilter":
                return new Mct.WebFilterBuilder ().end ().serialize ();
            default:
                return null;
        }
    }

    private Variant? answer (string path, string member, Variant body) {
        var uid = path.has_prefix ("/org/freedesktop/Accounts/User")
            ? (uint) uint64.parse (path.substring ("/org/freedesktop/Accounts/User".length)) : 0;
        switch (member) {
            case "FindUserById":
                return one (new Variant.object_path ("/org/freedesktop/Accounts/User%lld".printf (
                    body.get_child_value (0).get_int64 ())));
            case "GetAll":
                var values = new VariantBuilder (VariantType.VARDICT);
                var iface = body.get_child_value (0).get_string ();
                var prefix = "%u %s ".printf (uid, iface);
                // What accountsservice says for an account nothing was set on
                var fresh = defaults (iface);
                for (size_t i = 0; fresh != null && i < fresh.n_children (); i++) {
                    var entry = fresh.get_child_value (i);
                    var name = entry.get_child_value (0).get_string ();
                    if (!((prefix + name) in properties)) {
                        values.add ("{sv}", name, entry.get_child_value (1).get_variant ());
                    }
                }
                properties.foreach ((key, value) => {
                    if (key.has_prefix (prefix)) {
                        values.add ("{sv}", key.substring (prefix.length), value);
                    }
                });
                return one (values.end ());
            case "Set":
                properties["%u %s %s".printf (uid, body.get_child_value (0).get_string (),
                                              body.get_child_value (1).get_string ())]
                    = body.get_child_value (2).get_variant ();
                announce_change (path, body);
                return null;
            case "CheckAuthorization":
                return one (new Variant.tuple ({
                    new Variant.boolean (authorize), new Variant.boolean (false), new Variant.parsed ("@a{ss} {}")
                }));
            case "ListSessions":
                return one (sessions);
            case "Get":
                var key = "%s %s".printf (path, body.get_child_value (1).get_string ());
                return one (new Variant.variant (session_properties[key] ?? new Variant.string ("")));
            case "ReviewFor":
                return one (new Variant.string (review));
            case "CallPeerFor":
                return one (new Variant.string (pairing_reply));
            case "Start":
                return one (new Variant.string ("AA:BB"));
            case "StartUnit":
            case "StopUnit":
                return one (new Variant.object_path ("/job/1"));
            default:
                return null;
        }
    }
}

string fake_dir;

void put_file (string name, string contents) {
    try {
        FileUtils.set_contents (Path.build_filename (fake_dir, name), contents);
    } catch (FileError e) {
        error ("%s", e.message);
    }
}

string read_file (string name) {
    string contents = "";
    try {
        FileUtils.get_contents (Path.build_filename (fake_dir, name), out contents);
    } catch (FileError e) {
        // Not written yet
        contents = "";
    }
    return contents;
}

/* The programs run so far, as "name arguments" lines */
string ran () {
    return read_file ("log");
}

void forget_ran () {
    put_file ("log", "");
}

void remove_tree (string path) {
    if (!FileUtils.test (path, FileTest.IS_SYMLINK) && FileUtils.test (path, FileTest.IS_DIR)) {
        try {
            var dir = Dir.open (path);
            unowned string? name;
            while ((name = dir.read_name ()) != null) {
                remove_tree (Path.build_filename (path, name));
            }
        } catch (FileError e) {
            warning ("%s", e.message);
        }
        DirUtils.remove (path);
    } else {
        FileUtils.unlink (path);
    }
}

/* A folder for everything, with the fake programs first on PATH. Before anything looks at the environment. */
void make_world () {
    try {
        fake_dir = DirUtils.make_tmp ("family-test-XXXXXX");
        put_file ("fake", PROGRAMS);
        FileUtils.chmod (Path.build_filename (fake_dir, "fake"), 0755);
        DirUtils.create (Path.build_filename (fake_dir, "bin"), 0755);
        foreach (unowned var name in new string[] {
            "tailscale", "flatpak", "getent", "useradd", "chpasswd", "runuser", "userdel", "loginctl", "id",
            "gpasswd", "systemctl", "dbus-run-session"
        }) {
            File.new_for_path (Path.build_filename (fake_dir, "bin", name)).make_symbolic_link ("../fake");
        }
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    Environment.set_variable ("FAKE_DIR", fake_dir, true);
    Environment.set_variable ("PATH", Path.build_filename (fake_dir, "bin") + ":" + Environment.get_variable ("PATH"),
                              true);
    Environment.set_variable ("LANGUAGE", "C", true);
    put_file ("prefs.json", "{\"OperatorUser\":\"\",\"WantRunning\":true}");
}

/* A tailnet as `tailscale status --json` shows it: this device, and peers given as id, name, address */
string status_json (string[] peers, string state = "Running") {
    var text = new StringBuilder ();
    text.append ("{\"BackendState\":\"%s\",".printf (state));
    text.append ("\"Self\":{\"ID\":\"node-self\",\"HostName\":\"This PC\",\"TailscaleIPs\":[\"127.0.0.1\"]},");
    text.append ("\"User\":{\"1\":{\"LoginName\":\"alex@example.com\"}},\"Peer\":{");
    for (var i = 0; i + 2 < peers.length; i += 3) {
        text.append ("%s\"k%d\":{\"ID\":\"%s\",\"HostName\":\"%s\",\"TailscaleIPs\":[\"%s\"],".printf (
            i > 0 ? "," : "", i, peers[i], peers[i + 1], peers[i + 2]));
        text.append ("\"Online\":true,\"OS\":\"linux\",\"UserID\":1,\"KeyExpiry\":\"2027-03-01T00:00:00Z\"}");
    }
    text.append ("}}");
    return text.str;
}

string whois_json (string id, string user) {
    return "{\"Node\":{\"StableID\":\"%s\",\"ComputedName\":\"%s\"},\"UserProfile\":{\"LoginName\":\"%s\"}}"
        .printf (id, id, user);
}

async void nap (uint milliseconds) {
    Timeout.add (milliseconds, nap.callback);
    yield;
}
