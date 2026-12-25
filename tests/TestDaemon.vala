/* oculus-familyd as a whole. The test plays the other computer of each link over the real protocol on loopback, and
 * the system services and programs are FakeWorld's. */
using Family;
using OculusLink;

/* Who is calling is the test's to say: the bus would only ever report the account running it */
class TestDaemon : Daemon {
    public uint caller = 0;

    public TestDaemon (string directory) {
        Object (state_dir: directory);
    }

    protected override async int caller_uid (BusName sender) throws GLib.Error {
        return (int) caller;
    }
}

const uint KID = 41001;
const uint GROWNUP = 41700;
const uint PARENT_ACCOUNT = 41600;
const string APPS = "com.endlessm.ParentalControls.AppFilter";
const string WEB = "org.freedesktop.Malcontent.WebFilter";
const string HASH = "$6$saltsalt$abcdefghijklmnopqrstuvwxyz0123456789";
const BusName CALLER = (BusName) ":1.999";

FakeBus fake;
/* RemoteAdmin only borrows these */
string accounts_path;
string merged_path;
string homed_path;
TestDaemon service;

/* A computer the test plays: it listens on a loopback address of its own, and keeps what it is sent */
class Computer : Object {
    public KeyPair signing = KeyPair.signing ();
    public KeyPair sealing = KeyPair.sealing ();
    public string device;
    public string address;
    /* What the service said about its side of the link */
    public string link = "";
    public string their_sign = "";
    public string their_box = "";
    public Gee.ArrayList<string> messages = new Gee.ArrayList<string> ();
    public Gee.ArrayList<string> asked = new Gee.ArrayList<string> ();
    public HashTable<string, string> answers = new HashTable<string, string> (str_hash, str_equal);
    public HashTable<string, string> args = new HashTable<string, string> (str_hash, str_equal);
    public OculusLink.Client client = new OculusLink.Client (OculusLink.PORT);
    private Soup.Server server;

    public Computer (string device, string address) throws GLib.Error {
        this.device = device;
        this.address = address;
        server = new Soup.Server ("server-header", "test");
        server.add_handler ("/v1", handle);
        server.listen (new InetSocketAddress.from_string (address, OculusLink.PORT), 0);
    }

    public void stop () {
        server.disconnect ();
    }

    private void handle (Soup.Server source, Soup.ServerMessage request, string path,
                         HashTable<string, string>? query) {
        var body = (string) request.get_request_body ().flatten ().get_data ();
        var method = path.substring ("/v1/".length);
        var reply = answers[method] ?? "{}";
        try {
            if (method == "hello") {
                // Asked with no body by a service looking for devices that hold messages
                asked.add (method);
            } else if (method == "deposit") {
                var envelope = Envelope.read (parse_object (body), new DateTime.now_utc ().to_unix ());
                messages.add (envelope.open (their_box, sealing.secret_key));
            } else {
                asked.add (method);
                var object = parse_object (body);
                if (object.has_member ("args")) {
                    var node = new Json.Node (Json.NodeType.OBJECT);
                    node.set_object (object.get_object_member ("args"));
                    args[method] = to_json (node);
                }
                var signature = request.get_request_headers ().get_one (SIGNATURE_HEADER);
                if (signature != null) {
                    assert (verify (body, signature, their_sign));
                    request.get_response_headers ().append (
                        SIGNATURE_HEADER, sign (reply_to_sign (str (object, "nonce"), reply), signing.secret_key));
                }
            }
        } catch (GLib.Error e) {
            error ("%s: %s", path, e.message);
        }
        request.set_status (reply.has_prefix ("{\"error\"") ? 403 : 200, null);
        request.set_response ("application/json", Soup.MemoryUse.COPY, reply.data);
    }

    /* A signed request on the link, as the parent's computer makes them */
    public async Json.Object call (string method, Json.Object? args = null) throws GLib.Error {
        return yield client.call_signed (link, signing.secret_key, their_sign, "127.0.0.1", method, args);
    }

    /* A sealed message to the service, then time for it to be acted on */
    public async void message (string payload) throws GLib.Error {
        var envelope = Envelope.seal (payload, "node-self", link, their_box, sealing.secret_key,
                                      new DateTime.now_utc ().to_unix ());
        // Answered once the message has been acted on. Not deposit (): that gives up after a few seconds, and a busy
        // machine takes longer over an install
        yield client.post ("127.0.0.1", "deposit", envelope.to_text (), null);
    }

    /* The next message the service sends here */
    public async Json.Object next () throws GLib.Error {
        for (var i = 0; i < 600 && messages.size == 0; i++) {
            yield nap (50);
        }
        assert (messages.size > 0);
        return parse_object (messages.remove_at (0));
    }
}

Json.Object args_of (string first, ...) {
    var object = new Json.Object ();
    var list = va_list ();
    for (unowned string? name = first; name != null; name = list.arg<unowned string?> ()) {
        unowned string value = list.arg<unowned string> ();
        object.set_string_member (name, value);
    }
    return object;
}

async Json.Object state () throws GLib.Error {
    return parse_object (yield service.get_state (CALLER));
}

string whois_of (Computer computer) {
    return whois_json (computer.device, "alex@example.com");
}

/* ---- The child's computer ---- */

async void test_invitations () throws GLib.Error {
    service.caller = GROWNUP;
    var before = yield state ();
    assert (!before.get_boolean_member ("managed"));
    assert (before.get_array_member ("parents").get_length () == 0);

    var peers = yield service.get_peers ();
    var parser = new Json.Parser ();
    parser.load_from_data (peers);
    assert (parser.get_root ().get_array ().get_length () == 3);
    assert (peers.contains ("\"node-parent\""));

    foreach (unowned var users in new string[] { "", "nobody-here", "root", "-x" }) {
        try {
            yield service.invite_parent ("node-parent", users == "" ? new string[0] : new string[] { users }, CALLER);
            assert_not_reached ();
        } catch (LinkError e) {
            assert (e is LinkError.INVALID);
        }
    }
    try {
        yield service.invite_parent ("node-unknown", { "kid" }, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }
    fake.authorize = false;
    try {
        yield service.invite_parent ("node-parent", { "kid" }, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    fake.authorize = true;
    assert (service.store.invitations.size == 0);

    yield service.invite_parent ("node-parent", { "kid" }, CALLER);
    // Inviting again replaces, and cancelling removes
    yield service.invite_parent ("node-parent", { "kid" }, CALLER);
    var invitations = (yield state ()).get_array_member ("invitations");
    assert (invitations.get_length () == 1);
    assert (invitations.get_object_element (0).get_string_member ("device-name") == "Parent PC");
    yield service.cancel_invitation ("node-parent", CALLER);
    assert ((yield state ()).get_array_member ("invitations").get_length () == 0);
    yield service.invite_parent ("node-parent", { "kid" }, CALLER);
}

async Json.Object link_request (Computer parent, string person) throws GLib.Error {
    var object = args_of ("person", person, "sign-key", parent.signing.public_key, "box-key",
                          parent.sealing.public_key, "password-hash", HASH, "ssh-key", "ssh-ed25519 AAAAC3 alex@pc");
    var node = new Json.Node (Json.NodeType.OBJECT);
    node.set_object (object);
    return yield parent.client.post ("127.0.0.1", "link", to_json (node), null);
}

async void take_link (Computer parent, Json.Object reply) {
    parent.link = str (reply, "link");
    parent.their_sign = str (reply, "sign-key");
    parent.their_box = str (reply, "box-key");
}

async void test_linking (Computer parent) throws GLib.Error {
    // get_hello () gives up after four seconds, which the first call on a busy machine can need more than
    Json.Object? hello = null;
    for (var i = 0; hello == null; i++) {
        try {
            hello = yield parent.client.get_hello ("127.0.0.1");
        } catch (GLib.Error e) {
            assert (i < 5);
        }
    }
    assert (str (hello, "service") == "oculus-family");

    // Not a request it can use
    try {
        yield link_request (parent, "");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    assert (!service.store.managed ());

    put_file ("groups", "kid wheel\n");
    var reply = yield link_request (parent, "Alex Example");
    yield take_link (parent, reply);
    assert (str (reply, "account") == "parent-alex");
    assert (str (reply, "device-name") == "This PC");
    assert (strings (reply, "users")[0] == "kid");
    assert (ran ().contains ("useradd --create-home --shell /bin/bash --groups wheel,oculus-remote-admin --comment " +
                             "Alex Example (Remote Administrator) parent-alex\n"));
    assert (read_file ("chpasswd.in") == "parent-alex:%s\n".printf (HASH));
    assert (read_file ("home-parent-alex/.ssh/authorized_keys") == "ssh-ed25519 AAAAC3 alex@pc\n");
    assert (read_file ("accounts/parent-alex").contains ("SystemAccount=true"));
    assert (ran ().contains ("gpasswd --delete kid wheel\n"));
    assert (!fake.get_property_value (KID, APPS, "AllowUserInstallation").get_boolean ());
    assert (read_file ("lock/family-managed").contains ("parent manages"));
    var rules = read_file ("rules.d/oculus.rules");
    assert (rules.contains ("unix-group:oculus-remote-admin"));
    assert (rules.contains ("var users = [\"kid\", ];"));
    assert ((yield state ()).get_boolean_member ("managed"));

    // The same parent linking again keeps the account and gets new keys; no second account
    yield service.invite_parent ("node-parent", { "sam" }, CALLER);
    forget_ran ();
    var again = yield link_request (parent, "Alex Example");
    yield take_link (parent, again);
    assert (str (again, "account") == "parent-alex");
    assert (!ran ().contains ("useradd"));
    assert (service.store.links.size == 1);
    assert (service.store.links[0].users.length == 2);

    // Without an invitation nobody links
    try {
        yield link_request (parent, "Alex Example");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("not expecting"));
    }
}

async void test_signed_requests (Computer parent) throws GLib.Error {
    var status = yield parent.call ("status");
    assert (str (status, "account") == "parent-alex");
    var first = status.get_array_member ("users").get_object_element (0);
    assert (str (first, "name") == "sam" || str (first, "name") == "kid");
    var names = "";
    foreach (var element in status.get_array_member ("users").get_elements ()) {
        names += str (element.get_object (), "full-name") + ";";
    }
    // An account without a full name is called by its login
    assert (names == "sam;Kit Example;");

    // Only what the link's key signed, from the link's own device, for the method it names
    var stranger = KeyPair.signing ();
    try {
        yield parent.client.call_signed (parent.link, stranger.secret_key, parent.their_sign, "127.0.0.1", "status");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("Not linked"));
    }
    put_file ("whois.json", whois_json ("node-other", "alex@example.com"));
    try {
        yield parent.call ("status");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("Not linked"));
    }
    put_file ("whois.json", whois_of (parent));
    var body = request_body (parent.link, "status", new DateTime.now_utc ().to_unix (), random_id ());
    yield parent.client.post ("127.0.0.1", "status", body, parent.signing.secret_key);
    try {
        yield parent.client.post ("127.0.0.1", "status", body, parent.signing.secret_key);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("already used"));
    }
    try {
        yield parent.client.post ("127.0.0.1", "unlink",
                                  request_body (parent.link, "status", new DateTime.now_utc ().to_unix (), random_id ()),
                                  parent.signing.secret_key);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("something else"));
    }
    try {
        yield parent.call ("make-coffee");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("Unknown request"));
    }
}

async Json.Object set_policy (Computer parent, string kind, string value, string base_revision) throws GLib.Error {
    return yield parent.call ("set-policy", args_of ("user", "kid", "kind", kind, "value", value, "base", base_revision));
}

async void test_policies (Computer parent) throws GLib.Error {
    fake.set_property_value (KID, APPS, "AppFilter", new Variant.parsed ("(false, ['/usr/bin/game', '/usr/bin/bash'])"));
    put_file ("flatpak-system", "com.example.Paint\tcom.example.Paint/x86_64/stable\n");
    put_file ("flatpak-user", "org.example.Own/x86_64/stable\tOwn Game\tA game\n");
    DirUtils.create_with_parents (Path.build_filename (fake_dir, "home-kid/.local/share/waydroid/data/icons"), 0700);
    put_file ("home-kid/.local/share/waydroid/data/icons/a.b.png", "\x89PNG\r\n\x1a\n and the rest");

    var policy = yield parent.call ("policy", args_of ("user", "kid"));
    assert (str (policy, "full-name") == "Kit Example");
    assert (str (policy, "apps").contains ("/usr/bin/game"));
    assert (str (policy, "activity").contains ("'record': <true>"));
    var own = "";
    foreach (var element in policy.get_array_member ("applications").get_elements ()) {
        var app = element.get_object ();
        if (str (app, "id") == "org.example.Own.desktop") {
            own = str (app, "ref") + " " + str (app, "name");
        }
    }
    assert (own == "app/org.example.Own/x86_64/stable Own Game");

    // A change made on top of something else is refused
    try {
        yield set_policy (parent, "activity", "{'record': <false>}", "stale");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("in the meantime"));
    }
    var set = yield set_policy (parent, "activity", "{'record': <false>}", str (policy, "activity-revision"));
    assert (str (set, "value").contains ("'record': <false>"));
    set = yield set_policy (parent, "ai", "{'allowed': <['ask', 'bogus']>}", str (policy, "ai-revision"));
    assert (str (set, "value") == "{'allowed': <['ask']>}");
    assert (read_file ("ai/%u".printf (KID)).has_suffix ("Time & Limits.\nask\n"));
    set = yield set_policy (
        parent, "week",
        "{'Scheduled': <true>, 'Budgeted': <false>, 'Weekdays': <(uint32 0, uint32 86400, uint32 3600)>, " +
        "'Weekend': <(uint32 0, uint32 86400, uint32 3600)>}", str (policy, "week-revision"));
    assert (str (set, "value").contains ("86400"));

    var apps = "{'AppFilter': <(false, ['/usr/bin/other'])>, 'OarsFilter': <('oars-1.1', @a{ss} {})>, " +
               "'AllowUserInstallation': <false>, 'AllowSystemInstallation': <false>}";
    // The AI lock changed the blocked apps, so the revision read before it is out of date
    var current = yield parent.call ("policy", args_of ("user", "kid"));
    assert (str (current, "apps").contains ("/usr/bin/oculus-agent"));
    yield set_policy (parent, "apps", apps, str (current, "apps-revision"));
    assert (fake.get_property_value (KID, APPS, "AppFilter").print (false).contains ("/usr/bin/other"));

    foreach (unowned var kind in new string[] { "activity", "ai" }) {
        var now = yield parent.call ("policy", args_of ("user", "kid"));
        try {
            yield set_policy (parent, kind, "{'nothing': <true>}", str (now, kind + "-revision"));
            assert_not_reached ();
        } catch (LinkError e) {
            assert (e.message.contains ("Unknown policy"));
        }
    }
    try {
        yield set_policy (parent, "colour", "{}", "");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("Unknown policy"));
    }
    try {
        yield parent.call ("policy", args_of ("user", "grownup"));
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("not supervised"));
    }

    // Guarded programs are told to the guard, but never a shell; a refusal is passed on
    yield set_policy (parent, "apps", apps.replace ("['/usr/bin/other']", "['/usr/bin/other', '/usr/bin/bash']"),
                      str (yield parent.call ("policy", args_of ("user", "kid")), "apps-revision"));
}

async void test_screen (Computer parent) throws GLib.Error {
    try {
        yield parent.call ("view-screen", args_of ("user", "kid"));
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("signed in"));
    }
    service.caller = KID;
    yield service.register_viewer ((BusName) fake.unique_name);
    fake.clear_log ();
    var view = yield parent.call ("view-screen", args_of ("user", "kid"));
    assert (view.get_int_member ("port") == ASSIST_PORT);
    assert (str (view, "fingerprint") == "AA:BB");
    // The password given out is the one the session was started with, view-only
    assert (fake.log ().contains ("'127.0.0.1', '%s', false".printf (str (view, "password"))));

    fake.errors["Start"] = "org.freedesktop.DBus.Error.Failed";
    try {
        yield parent.call ("view-screen", args_of ("user", "kid"));
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("could not be shared"));
    }
    // A session that has gone is forgotten
    fake.errors["Start"] = "org.freedesktop.DBus.Error.ServiceUnknown";
    try {
        yield parent.call ("view-screen", args_of ("user", "kid"));
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("signed in"));
    }
    fake.errors.remove ("Start");

    // The parent's own desktop is started for them, and its agent reports in
    fake.clear_log ();
    Timeout.add (700, () => {
        service.caller = PARENT_ACCOUNT;
        service.register_viewer.begin ((BusName) fake.unique_name);
        return Source.REMOVE;
    });
    var desktop = yield parent.call ("desktop");
    assert (desktop.get_int_member ("port") == DESKTOP_PORT);
    assert (fake.log ().contains ("StartUnit /org/freedesktop/systemd1 ('oculus-remote-desktop@parent-alex.service'"));

    service.caller = KID;
    try {
        yield service.desktop_ended (CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    service.caller = PARENT_ACCOUNT;
    fake.clear_log ();
    yield service.desktop_ended (CALLER);
    assert (fake.log ().contains ("StopUnit /org/freedesktop/systemd1 ('oculus-remote-desktop@parent-alex.service'"));
}

/* ---- Asking a parent ---- */

async string request_state (uint uid, string kind) throws GLib.Error {
    service.caller = uid;
    var parser = new Json.Parser ();
    parser.load_from_data (yield service.get_requests (CALLER));
    var found = "";
    foreach (var element in parser.get_root ().get_array ().get_elements ()) {
        var request = element.get_object ().get_object_member ("request");
        if (str (request, "kind") == kind) {
            found = str (request, "state");
        }
    }
    return found;
}

/* The request the service sent the parent, which the parent answers */
async Json.Object answer_next (Computer parent, bool approve) throws GLib.Error {
    var sent = yield parent.next ();
    assert (str (sent, "type") == "request");
    var request = sent.get_object_member ("request");
    yield parent.message ("{\"type\":\"answer\",\"id\":\"%s\",\"approve\":%s}".printf (
        str (request, "id"), approve.to_string ()));
    return request;
}

async void test_asking (Computer parent) throws GLib.Error {
    service.caller = GROWNUP;
    assert (!yield service.can_ask (CALLER));
    assert ((yield service.get_website_request ("games.example", CALLER)) == "none");
    service.caller = KID;
    assert (yield service.can_ask (CALLER));
    assert ((yield service.get_website_request ("games.example", CALLER)) == "");

    /* A website */
    fake.set_property_value (KID, WEB, "FilterType", new Variant.uint32 (1));
    fake.set_property_value (KID, WEB, "CustomBlockList", new Variant.strv ({ "games.example", "other.example" }));
    bool blocked;
    string reason;
    yield service.get_website_status ("www.games.example", CALLER, out blocked, out reason);
    assert (blocked && reason == "Added by your parent");
    try {
        yield service.ask_website ("fine.example", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("isn’t blocked"));
    }
    yield service.ask_website ("games.example", CALLER);
    // Asking again while it waits does not send a second one
    yield service.ask_website ("games.example", CALLER);
    assert ((yield service.get_website_request ("games.example", CALLER)) == "waiting");
    fake.clear_log ();
    var request = yield answer_next (parent, true);
    assert (str (request, "message") == "Added by your parent");
    assert (parent.messages.size == 0);
    assert ((yield request_state (KID, "website")) == "done");
    assert (fake.get_property_value (KID, WEB, "CustomAllowList").print (false)
            == "['games.example', 'www.games.example']");
    assert (fake.get_property_value (KID, WEB, "CustomBlockList").print (false) == "['other.example']");
    assert (fake.log ().contains ("UpdateFilters"));

    /* An administrator's password does the same without asking */
    yield service.allow_website ("other.example", CALLER);
    yield service.get_website_status ("other.example", CALLER, out blocked, out reason);
    assert (!blocked && reason == "");
    try {
        yield service.allow_website ("not a site", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }

    /* An app */
    fake.set_property_value (KID, APPS, "AppFilter", new Variant.parsed ("(false, ['/usr/bin/game'])"));
    try {
        yield service.ask_app ("/usr/bin/not-blocked", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("nothing to ask"));
    }
    yield service.ask_app ("/usr/bin/game", CALLER);
    request = yield answer_next (parent, true);
    assert (str (request, "detail") == "/usr/bin/game");
    assert ((yield request_state (KID, "app")) == "done");
    assert (!fake.get_property_value (KID, APPS, "AppFilter").print (false).contains ("/usr/bin/game"));

    /* An AI feature */
    yield service.ask_ai ("cloud", CALLER);
    assert ((yield service.get_ai_request ("cloud", CALLER)) == "waiting");
    yield answer_next (parent, true);
    assert ((yield service.get_ai_request ("cloud", CALLER)) == "done");
    assert ("cloud" in read_file ("ai/%u".printf (KID)).split ("\n"));
    try {
        yield service.ask_ai ("cloud", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("nothing to ask"));
    }

    /* An Android app */
    yield service.ask_android_install ("org.example.game", "Great Game", CALLER);
    request = yield answer_next (parent, true);
    assert (str (request, "message") == "Great Game (org.example.game)");
    assert ((yield request_state (KID, "install")) == "done");
    assert (fake.get_property_value (KID, APPS, "AppFilter").print (false).contains ("org.example.game"));

    /* A Flatpak, named by the computer's own remote */
    put_file ("remote-ls", "app/com.example.Paint/x86_64/stable\tPaint\n");
    try {
        yield service.ask_install ("app/com.example.Gone/x86_64/stable", "flathub", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("not available"));
    }
    try {
        yield service.ask_install ("app/--evil/x86_64/stable", "flathub", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("nothing to ask"));
    }
    forget_ran ();
    yield service.ask_install ("app/com.example.Paint/x86_64/stable", "flathub", CALLER);
    request = yield answer_next (parent, true);
    assert (str (request, "message") == "Paint");
    assert (ran ().contains ("flatpak install --system -y --noninteractive --or-update flathub " +
                             "app/com.example.Paint/x86_64/stable\n"));
    assert ((yield request_state (KID, "install")) == "done");

    /* An install that fails says so */
    yield service.ask_install ("app/com.example.Paint/x86_64/stable", "flathub", CALLER);
    var sent = yield parent.next ();
    put_file ("fail-dbus-run-session", "");
    yield parent.message ("{\"type\":\"answer\",\"id\":\"%s\",\"approve\":true}".printf (
        str (sent.get_object_member ("request"), "id")));
    FileUtils.unlink (Path.build_filename (fake_dir, "fail-dbus-run-session"));
    assert ((yield request_state (KID, "install")) == "failed");

    /* No */
    fake.set_property_value (KID, APPS, "AppFilter", new Variant.parsed ("(false, ['/usr/bin/game'])"));
    yield service.ask_app ("/usr/bin/game", CALLER);
    yield answer_next (parent, false);
    assert ((yield request_state (KID, "app")) == "declined");
    assert (fake.get_property_value (KID, APPS, "AppFilter").print (false).contains ("/usr/bin/game"));

    /* A message that the link's parent did not seal is ignored */
    yield service.ask_app ("/usr/bin/game", CALLER);
    sent = yield parent.next ();
    var secret = parent.sealing;
    parent.sealing = KeyPair.sealing ();
    yield parent.message ("{\"type\":\"answer\",\"id\":\"%s\",\"approve\":true}".printf (
        str (sent.get_object_member ("request"), "id")));
    parent.sealing = secret;
    assert ((yield request_state (KID, "app")) == "waiting");
}

async void test_time (Computer parent) throws GLib.Error {
    service.caller = KID;
    try {
        yield service.ask_time ("sam", 30, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    try {
        yield service.ask_time ("kid", 7, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }

    // A schedule that is over for every day: from 00:00 to 00:01
    var minute = new DateTime.now_local ();
    var over = minute.get_hour () == 0 && minute.get_minute () < 2 ? "43200, uint32 43260" : "0, uint32 60";
    yield service.set_week (
        "kid", "{'Scheduled': <true>, 'Budgeted': <false>, 'Weekdays': <(uint32 %s, uint32 0)>, ".printf (over) +
        "'Weekend': <(uint32 %s, uint32 0)>}".printf (over), CALLER);
    assert ((yield service.get_week ("kid", CALLER)).contains ("'Scheduled': <true>"));
    bool allowed;
    string reason;
    yield service.check_access ("kid", CALLER, out allowed, out reason);
    assert (!allowed && reason.has_prefix ("Screen time is from "));
    var status = parse_object (yield service.get_time_status ("kid", CALLER));
    assert (status.get_boolean_member ("limited") && status.get_boolean_member ("can-ask"));
    assert (!status.get_boolean_member ("allowed"));
    service.caller = GROWNUP;
    yield service.check_access ("kid", CALLER, out allowed, out reason);
    assert (!allowed);
    service.caller = 41500;
    try {
        yield service.check_access ("kid", CALLER, out allowed, out reason);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    try {
        yield service.set_week ("root", "{}", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    try {
        yield service.get_week ("nobody-here", (BusName) ":1.5");
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }

    /* The service looks at the sessions every ten seconds: one that is out of time is locked */
    var sessions = new VariantBuilder (new VariantType ("a(susso)"));
    sessions.add ("(susso)", "c1", KID, "kid", "seat0", new ObjectPath ("/session/c1"));
    sessions.add ("(susso)", "greeter", 990, "greetd", "seat0", new ObjectPath ("/session/g"));
    fake.sessions = sessions.end ();
    fake.session_properties["/session/c1 Type"] = new Variant.string ("wayland");
    fake.session_properties["/session/c1 Class"] = new Variant.string ("user");
    fake.session_properties["/session/c1 LockedHint"] = new Variant.boolean (false);
    fake.session_properties["/session/c1 Active"] = new Variant.boolean (true);
    fake.clear_log ();
    for (var i = 0; i < 400 && !fake.log ().contains ("LockSession"); i++) {
        yield nap (100);
    }
    assert (fake.log ().contains ("LockSession /org/freedesktop/login1 ('c1',)"));
    assert (!fake.log ().contains ("TerminateSession"));
    fake.sessions = new Variant.parsed ("@a(susso) []");
    service.caller = KID;
    status = parse_object (yield service.get_time_status ("kid", CALLER));
    var used = status.get_int_member ("used");
    assert (used > 0);

    /* A parent gives more */
    yield service.ask_time ("kid", 30, CALLER);
    assert (str (parse_object (yield service.get_time_status ("kid", CALLER)), "request") == "waiting");
    yield answer_next (parent, true);
    assert (str (parse_object (yield service.get_time_status ("kid", CALLER)), "request") == "done");
    yield service.check_access ("kid", CALLER, out allowed, out reason);
    assert (allowed);
}

/* A password prompt in the child's session, seen on the bus and answered as the parent's account */
async void test_prompts (Computer parent) throws GLib.Error {
    var me = (uint) Posix.geteuid ();
    string[] users = service.store.links[0].users;
    users += "me";
    service.store.links[0].users = users;
    var agent = yield new DBusConnection.for_address (
        Environment.get_variable ("DBUS_SYSTEM_BUS_ADDRESS"),
        DBusConnectionFlags.AUTHENTICATION_CLIENT | DBusConnectionFlags.MESSAGE_BUS_CONNECTION);

    service.caller = me;
    assert ((yield service.prepare_prompt ("unknown-cookie", CALLER)) == "none");
    fake.begin_authentication (agent.unique_name, "org.example.act", "Do the thing", "cookie-1", 1,
                               PARENT_ACCOUNT);
    assert ((yield service.prepare_prompt ("cookie-1", CALLER)) == "ask");
    yield service.ask_permission ("cookie-1", CALLER);
    assert ((yield service.prepare_prompt ("cookie-1", CALLER)) == "waiting");
    fake.clear_log ();
    var request = yield answer_next (parent, true);
    assert (str (request, "message") == "Do the thing");
    // The prompt is still open: polkit is told the parent agreed
    assert (fake.log ().contains ("AuthenticationAgentResponse2"));
    assert (fake.log ().contains ("'cookie-1'"));
    assert ((yield service.prepare_prompt ("cookie-1", CALLER)) == "approved");

    /* One that closed before the answer: the same thing may be done once */
    fake.begin_authentication (agent.unique_name, "org.example.act", "Another thing", "cookie-2", 1,
                               PARENT_ACCOUNT);
    assert ((yield service.prepare_prompt ("cookie-2", CALLER)) == "ask");
    yield service.ask_permission ("cookie-2", CALLER);
    var sent = yield parent.next ();
    fake.cancel_authentication (agent.unique_name, "cookie-2");
    yield nap (1000);
    yield parent.message ("{\"type\":\"answer\",\"id\":\"%s\",\"approve\":true}".printf (
        str (sent.get_object_member ("request"), "id")));
    fake.clear_log ();
    fake.begin_authentication (agent.unique_name, "org.example.act", "Another thing", "cookie-3", 1,
                               PARENT_ACCOUNT);
    assert ((yield service.prepare_prompt ("cookie-3", CALLER)) == "approved");
    assert (fake.log ().contains ("'cookie-3'"));
    fake.begin_authentication (agent.unique_name, "org.example.act", "Another thing", "cookie-4", 1,
                               PARENT_ACCOUNT);
    assert ((yield service.prepare_prompt ("cookie-4", CALLER)) == "ask");

    // A prompt the parent's account could not answer is not offered
    fake.begin_authentication (agent.unique_name, "org.example.act", "Third thing", "cookie-5", 1, GROWNUP);
    assert ((yield service.prepare_prompt ("cookie-5", CALLER)) == "none");
    service.caller = GROWNUP;
    assert ((yield service.prepare_prompt ("cookie-5", CALLER)) == "none");
    yield agent.close ();
}

/* Messages for other devices are held, and given to them only */
async void test_holding (Computer parent) throws GLib.Error {
    var other = KeyPair.sealing ();
    var envelope = Envelope.seal ("held", "node-other", "some-link", other.public_key, parent.sealing.secret_key,
                                  new DateTime.now_utc ().to_unix ());
    yield parent.client.deposit ("127.0.0.1", envelope.to_text ());
    put_file ("whois.json", whois_json ("node-other", "alex@example.com"));
    var held = yield parent.client.post ("127.0.0.1", "collect", "{}", null);
    assert (held.get_array_member ("messages").get_length () == 1);
    yield parent.client.post ("127.0.0.1", "ack", "{\"ids\":[\"%s\"]}".printf (envelope.id), null);
    held = yield parent.client.post ("127.0.0.1", "collect", "{}", null);
    assert (held.get_array_member ("messages").get_length () == 0);
    put_file ("whois.json", whois_of (parent));

    service.caller = GROWNUP;
    yield service.set_relaying (false, CALLER);
    assert (!(yield state ()).get_boolean_member ("relaying"));
    try {
        yield parent.client.deposit ("127.0.0.1", envelope.to_text ());
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("does not hold"));
    }
    yield service.set_relaying (true, CALLER);
    assert ((yield state ()).get_boolean_member ("relaying"));
}

async void test_usage_and_activity (Computer parent) throws GLib.Error {
    service.caller = KID;
    bool supervised, record;
    yield service.get_activity_state (CALLER, out supervised, out record);
    assert (supervised && !record);
    var values = new HashTable<string, Variant> (str_hash, str_equal);
    values["kind"] = new Variant.string ("webpage");
    values["verb"] = new Variant.string ("visited");
    values["url"] = new Variant.string ("https://example.org/");
    values["title"] = new Variant.string ("Example page");
    yield service.report_activity (values, CALLER);
    assert (!(yield service.get_activity ("kid", "", CALLER)).contains ("Example page"));

    var policy = yield parent.call ("policy", args_of ("user", "kid"));
    yield set_policy (parent, "activity", "{'record': <true>}", str (policy, "activity-revision"));
    service.caller = KID;
    yield service.report_activity (values, CALLER);
    assert ((yield service.get_activity ("kid", "", CALLER)).contains ("Example page"));
    var reply = yield parent.call ("activity", args_of ("user", "kid", "date", ""));
    assert (reply.get_array_member ("events").get_length () == 1);
    reply = yield parent.call ("app-usage", args_of ("user", "kid", "date", ""));
    var usage = yield service.get_app_usage ("kid", "", CALLER);
    assert (str (reply, "date") == str (parse_object (usage), "date"));

    service.caller = 41500;
    foreach (var what in new bool[] { true, false }) {
        try {
            if (what) {
                yield service.get_activity ("kid", "", CALLER);
            } else {
                yield service.get_app_usage ("kid", "", CALLER);
            }
            assert_not_reached ();
        } catch (LinkError e) {
            assert (e is LinkError.REFUSED);
        }
    }
    service.caller = GROWNUP;
    yield service.get_activity_state (CALLER, out supervised, out record);
    assert (!supervised && record);
    assert ((yield service.get_applications ("kid", CALLER)).has_prefix ("["));
    service.caller = 41500;
    try {
        yield service.get_applications ("kid", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
    try {
        yield service.get_applications ("root", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }

    // Only the window manager says what is in front
    try {
        yield service.report_focus ("app.desktop", "App", (BusName) fake.unique_name);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }
}

async void test_unlinking (Computer parent) throws GLib.Error {
    service.caller = KID;
    try {
        yield service.remove_parent ("no-such-link", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }
    forget_ran ();
    fake.clear_log ();
    yield service.remove_parent (parent.link, CALLER);
    assert (fake.log ().contains ("'com.oculusdesktop.family.unlink'"));
    assert (ran ().contains ("userdel --remove --force parent-alex\n"));
    assert (!FileUtils.test (Path.build_filename (fake_dir, "lock/family-managed"), FileTest.EXISTS));
    assert (!FileUtils.test (Path.build_filename (fake_dir, "rules.d/oculus.rules"), FileTest.EXISTS));
    assert (fake.get_property_value (KID, APPS, "AllowUserInstallation").get_boolean ());
    assert (!service.store.managed ());
    // Nobody supervises the account any more: the AI lock goes at the next look
    service.caller = KID;
    assert (!yield service.can_ask (CALLER));
}

/* ---- The parent's computer ---- */

async void test_devices (Computer child) throws GLib.Error {
    service.caller = GROWNUP;
    try {
        yield service.add_device ("node-child", "short", "", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("8 characters"));
    }
    try {
        yield service.add_device ("node-child", "long enough", "not a key", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("SSH"));
    }
    child.answers["link"] = "{\"link\":\"\"}";
    try {
        yield service.add_device ("node-child", "long enough", "", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("bad reply"));
    }

    var id = random_id ();
    child.link = id;
    child.answers["link"] = (
        "{\"link\":\"%s\",\"account\":\"parent-gale\",\"device-name\":\"Kid PC\",\"sign-key\":\"%s\"," +
        "\"box-key\":\"%s\",\"users\":[\"kit\"]}").printf (id, child.signing.public_key, child.sealing.public_key);
    yield service.add_device ("node-child", "long enough", "", CALLER);
    var link = service.store.find (id);
    assert (!link.parent && link.owner_uid == GROWNUP && link.person == "Gale Example");
    child.their_sign = link.my_sign_public;
    child.their_box = link.my_box_public;

    var devices = (yield state ()).get_array_member ("devices");
    assert (devices.get_length () == 1);
    assert (devices.get_object_element (0).get_int_member ("key-expires")
            == new DateTime.utc (2027, 3, 1, 0, 0, 0).to_unix ());
    // Only its owner sees or uses it
    service.caller = 41500;
    assert ((yield state ()).get_array_member ("devices").get_length () == 0);
    try {
        yield service.get_device_status (id, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("No such device"));
    }
    service.caller = GROWNUP;

    child.answers["status"] = "{\"account\":\"parent-gale\"}";
    assert ((yield service.get_device_status (id, CALLER)).contains ("parent-gale"));

    child.answers["policy"] = "{\"full-name\":\"Kit\",\"activity\":\"old\"}";
    var policy = parse_object (yield service.get_device_policy (id, "kit", CALLER));
    assert (!policy.get_boolean_member ("offline") && str (policy, "activity") == "old");
    assert (str (parse_object (child.args["policy"]), "user") == "kit");

    child.answers["set-policy"] = "{\"value\":\"new\",\"revision\":\"r2\"}";
    var set = parse_object (yield service.set_device_policy (id, "kit", "activity", "new", "r1", CALLER));
    assert (str (set, "revision") == "r2");
    assert (str (parse_object (child.args["set-policy"]), "base") == "r1");

    child.answers["app-usage"] = "{\"date\":\"2026-01-01\"}";
    assert ((yield service.get_device_app_usage (id, "kit", "", CALLER)).contains ("2026-01-01"));
    child.answers["activity"] = "{\"events\":[]}";
    assert ((yield service.get_device_activity (id, "kit", "", CALLER)).contains ("events"));
    child.answers["view-screen"] = "{\"port\":3391}";
    var view = parse_object (yield service.view_screen (id, "kit", CALLER));
    assert (str (view, "address") == child.address);
    child.answers["desktop"] = "{\"port\":3390}";
    assert ((yield service.open_desktop (id, CALLER)).contains ("3390"));

    // A refusal is an answer, not a reason to show what was seen before
    child.answers["policy"] = "{\"error\":\"not yours\"}";
    try {
        yield service.get_device_policy (id, "kit", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("not yours"));
    }
    try {
        yield service.get_device_policy (id, "../kit", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("Bad name"));
    }

    /* The child asks, the parent answers from here */
    put_file ("whois.json", whois_of (child));
    var request = new Request () {
        id = "r1", kind = "website", person = "Kit", message = "Blocked", detail = "games.example",
        expires = new DateTime.now_utc ().to_unix () + 600, state = "waiting"
    };
    var builder = new Json.Builder ();
    builder.begin_object ();
    builder.set_member_name ("type").add_string_value ("request");
    builder.set_member_name ("request");
    request.write (builder);
    builder.end_object ();
    yield child.message (to_json (builder.get_root ()));
    var parser = new Json.Parser ();
    parser.load_from_data (yield service.get_requests (CALLER));
    var item = parser.get_root ().get_array ().get_object_element (0);
    assert (str (item, "device") == "Kid PC");
    assert (item.get_object_member ("request").get_boolean_member ("incoming"));
    try {
        yield service.answer_request ("no-such", true, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e.message.contains ("no longer waiting"));
    }
    yield service.answer_request ("r1", true, CALLER);
    var sent = yield child.next ();
    assert (str (sent, "type") == "answer" && str (sent, "id") == "r1" && sent.get_boolean_member ("approve"));

    // Taken back before it was answered
    request.id = "r2";
    builder.reset ();
    builder.begin_object ();
    builder.set_member_name ("type").add_string_value ("request");
    builder.set_member_name ("request");
    request.write (builder);
    builder.end_object ();
    yield child.message (to_json (builder.get_root ()));
    assert ((yield service.get_requests (CALLER)).contains ("\"r2\""));
    yield child.message ("{\"type\":\"withdraw\",\"id\":\"r2\"}");
    assert (!(yield service.get_requests (CALLER)).contains ("\"r2\""));

    fake.pairing_reply = "{\"links\":[]}";
    assert ((yield service.share_parent_account ("pair-1", CALLER)) == 0);
    assert (fake.log ().contains ("'oculus-family'"));
    service.caller = 0;
    assert ((yield service.handle ("grownup", "Laptop", "{\"op\":\"merge-offer\",\"devices\":[]}", CALLER))
            .contains ("\"links\""));
    try {
        yield service.handle ("nobody-here", "Laptop", "{}", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.INVALID);
    }
    service.caller = GROWNUP;
    try {
        yield service.handle ("grownup", "Laptop", "{}", CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.REFUSED);
    }

    /* Away: what was last seen, with the change made since */
    child.stop ();
    policy = parse_object (yield service.get_device_policy (id, "kit", CALLER));
    assert (policy.get_boolean_member ("offline"));
    assert (str (policy, "activity") == "new" && str (policy, "activity-revision") == "r2");
    try {
        yield service.remove_device (id, false, CALLER);
        assert_not_reached ();
    } catch (LinkError e) {
        assert (e is LinkError.UNREACHABLE);
    }
    assert (service.store.find (id) != null);
    yield service.remove_device (id, true, CALLER);
    assert (service.store.find (id) == null);
    assert (!FileUtils.test (Path.build_filename (service.state_dir, "policy-%s-kit.json".printf (id)),
                             FileTest.EXISTS));
}

async void run () throws GLib.Error {
    var parent = new Computer ("node-parent", "127.0.0.2");
    var child = new Computer ("node-child", "127.0.0.3");
    put_file ("whois.json", whois_of (parent));

    service = new TestDaemon (Path.build_filename (fake_dir, "state"));
    yield service.start (yield Bus.get (BusType.SYSTEM));
    uint refused_uid = 0;
    var refused_key = "";
    service.app_blocked.connect ((uid, key) => {
        refused_uid = uid;
        refused_key = key;
    });

    yield test_invitations ();
    yield test_linking (parent);
    yield test_signed_requests (parent);
    yield test_policies (parent);
    // The guard is told of the programs, though never of a shell
    for (var i = 0; i < 200 && !guard_blocked ().contains ("/usr/bin/other"); i++) {
        yield nap (50);
    }
    assert ("%u:/usr/bin/other\n".printf (KID) in guard_blocked ());
    assert (!("bash" in guard_blocked ()));
    guard_refuse (KID, "/usr/bin/other");
    assert (refused_uid == KID && refused_key == "/usr/bin/other");
    yield test_screen (parent);
    yield test_asking (parent);
    yield test_time (parent);
    yield test_prompts (parent);
    yield test_holding (parent);
    yield test_usage_and_activity (parent);
    yield test_unlinking (parent);
    yield test_devices (child);
}

int main () {
    // Before anything connects to a bus or looks at PATH
    if (Environment.find_program_in_path ("dbus-daemon") == null) {
        return 77;
    }
    make_world ();
    put_file ("status.json", status_json ({ "node-parent", "Parent PC", "127.0.0.2", "node-child", "Kid PC",
                                         "127.0.0.3", "node-other", "Other", "127.0.0.4" }));
    put_file ("passwd-list", "root:x:0:0::/root:/bin/sh\n");
    DirUtils.create (Path.build_filename (fake_dir, "home-parent-alex"), 0700);
    var bus = new TestDBus (TestDBusFlags.NONE);
    bus.up ();
    Environment.set_variable ("DBUS_SYSTEM_BUS_ADDRESS", bus.get_bus_address (), true);

    accounts_path = Path.build_filename (fake_dir, "accounts");
    RemoteAdmin.accounts_dir = accounts_path;
    merged_path = Path.build_filename (fake_dir, "merged");
    RemoteAdmin.merged_dir = merged_path;
    homed_path = Path.build_filename (fake_dir, "homed");
    RemoteAdmin.homed_dir = homed_path;
    // These classes set their defaults when first used: that has to be over before they are changed
    foreach (var type in new Type[] { typeof (Lockdown), typeof (AiPolicy), typeof (CatalogEntry), typeof (WebFilters) }) {
        type.class_ref ();
    }
    Lockdown.marker = Path.build_filename (fake_dir, "lock/family-managed");
    Lockdown.rules_path = Path.build_filename (fake_dir, "rules.d/oculus.rules");
    DirUtils.create (Path.build_filename (fake_dir, "rules.d"), 0755);
    AiPolicy.default_dir = Path.build_filename (fake_dir, "ai");
    CatalogEntry.appstream_dir = Path.build_filename (fake_dir, "appstream");
    WebFilters.cache_dir = Path.build_filename (fake_dir, "webd");

    var loop = new MainLoop ();
    try {
        Sodium.init ();
        fake = new FakeBus (bus.get_bus_address ());
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    var done = false;
    run.begin ((obj, res) => {
        try {
            run.end (res);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
        done = true;
        loop.quit ();
    });
    loop.run ();
    assert (done);
    remove_tree (fake_dir);
    // Not bus.down (): it insists that every connection is gone, and the service keeps the system bus
    bus.stop ();
    return 0;
}
