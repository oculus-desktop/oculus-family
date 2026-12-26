using Family;
using OculusLink;

[CCode (cname = "g_assert_cmpint", cheader_filename = "glib.h")]
extern void assert_cmpint64 (int64 n1, CompareOperator cmp, int64 n2);

void test_signatures () {
    var keys = KeyPair.signing ();
    var other = KeyPair.signing ();
    var body = request_body ("link", "status", 1000, random_id ());
    try {
        var signature = sign (body, keys.secret_key);
        assert_true (verify (body, signature, keys.public_key));
        assert_false (verify (body + " ", signature, keys.public_key));
        assert_false (verify (body, signature, other.public_key));
        assert_false (verify (body, "", keys.public_key));
        assert_false (verify (body, signature, "not a key"));
    } catch (LinkError e) {
        assert_not_reached ();
    }
}

bool refused (ReplayGuard guard, string nonce, int64 time, int64 now) {
    try {
        guard.check ("link", nonce, time, now);
        return false;
    } catch (LinkError e) {
        return true;
    }
}

void test_replays () {
    var guard = new ReplayGuard ();
    var nonce = random_id ();
    assert_false (refused (guard, nonce, 1000, 1000));
    assert_true (refused (guard, nonce, 1000, 1001));
    // Still remembered for as long as its time would be accepted
    assert_true (refused (guard, nonce, 1000, 1000 + MAX_CLOCK_SKEW));
    assert_true (refused (guard, random_id (), 1000, 1000 + MAX_CLOCK_SKEW + 1));
    assert_true (refused (guard, random_id (), 2000, 1000));
    assert_true (refused (guard, "short", 1000, 1000));
    assert_false (refused (guard, random_id (), 1000, 1000 + MAX_CLOCK_SKEW));
}

void test_store () {
    try {
        var dir = scratch;
        var path = Path.build_filename (dir, "links.json");
        var store = new Store (path);
        store.load ();
        assert_false (store.managed ());

        var link = new Link () {
            id = "abc", parent = true, device_id = "node1", account = "parent-alex", owner_uid = -1,
            my_sign_secret = "secret", created = 5
        };
        link.users = { "sam", "kit" };
        store.links.add (link);
        var invitation = new Invitation () { device_id = "node2", tailnet_user = "alex", expires = 100 };
        invitation.users = { "sam" };
        store.invitations.add (invitation);
        store.save ();

        Posix.Stat info;
        Posix.stat (path, out info);
        assert_true ((info.st_mode & 0777) == 0600);

        var again = new Store (path);
        again.load ();
        assert_true (again.managed ());
        var loaded = again.find ("abc");
        assert_cmpstr (loaded.account, CompareOperator.EQ, "parent-alex");
        assert_cmpstr (loaded.my_sign_secret, CompareOperator.EQ, "secret");
        assert_cmpint (loaded.users.length, CompareOperator.EQ, 2);
        assert_cmpint (loaded.owner_uid, CompareOperator.EQ, -1);

        assert_nonnull (again.invitation_for ("node2", 99));
        assert_null (again.invitation_for ("node2", 100));
        assert_null (again.invitation_for ("node1", 0));
        assert_false (again.expire_invitations (99));
        assert_true (again.expire_invitations (100));

        FileUtils.unlink (path);
        DirUtils.remove (dir);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

void test_sites () {
    assert_cmpstr (SiteRules.normalize (" WWW.Example.COM. "), CompareOperator.EQ, "www.example.com");
    assert_cmpstr (SiteRules.normalize ("bad host"), CompareOperator.EQ, "");
    assert_cmpstr (SiteRules.normalize ("a..b"), CompareOperator.EQ, "");
    var levels = SiteRules.levels ("a.b.example.com");
    assert_cmpstr (string.joinv (" ", levels), CompareOperator.EQ, "a.b.example.com b.example.com example.com");
    assert_cmpstr (string.joinv (" ", SiteRules.levels ("localhost")), CompareOperator.EQ, "localhost");
    assert_cmpstr (SiteRules.cache_name ("https://a-b.net/x.txt"), CompareOperator.EQ,
                   "https_3a_2f_2fa_2db_2enet_2fx_2etxt");

    var list = "# comment example.org\nnotexample.com\nexample.com.evil\r\nads.net\r\nexample.com";
    assert_true (SiteRules.list_contains ((char*) list, list.length, "example.com"));
    assert_true (SiteRules.list_contains ((char*) list, list.length, "notexample.com"));
    assert_true (SiteRules.list_contains ((char*) list, list.length, "ads.net"));
    assert_false (SiteRules.list_contains ((char*) list, list.length, "example.org"));
    assert_false (SiteRules.list_contains ((char*) list, list.length, "ample.com"));
    assert_false (SiteRules.list_contains ((char*) list, list.length, "example.co"));
    assert_false (SiteRules.list_contains ((char*) list, 0, "example.com"));
}

void test_revision () {
    try {
        var one = Variant.parse (null, "{'FilterType': <uint32 1>, 'BlockLists': <{'a': 'x', 'b': 'y'}>, 'Sites': <['b.com', 'a.com']>}");
        var same = Variant.parse (null, "{'Sites': <['a.com', 'b.com']>, 'BlockLists': <{'b': 'y', 'a': 'x'}>, 'FilterType': <uint32 1>}");
        assert_cmpstr (revision (one), CompareOperator.EQ, revision (same));
        var other = Variant.parse (null, "{'FilterType': <uint32 1>, 'BlockLists': <{'a': 'y', 'b': 'x'}>, 'Sites': <['b.com', 'a.com']>}");
        assert_cmpstr (revision (one), CompareOperator.NE, revision (other));
        // Order inside a pair is part of the value
        assert_cmpstr (revision (Variant.parse (null, "(uint32 1, uint32 2)")), CompareOperator.NE,
                       revision (Variant.parse (null, "(uint32 2, uint32 1)")));
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

void test_mail () {
    try {
        var child = KeyPair.sealing ();
        var parent = KeyPair.sealing ();
        var stranger = KeyPair.sealing ();
        var envelope = Envelope.seal ("{\"type\":\"request\"}", "node-parent", "abc", parent.public_key,
                                      child.secret_key, 1000);
        var carried = Envelope.read (parse_object (envelope.to_text ()), 1001);
        assert_cmpstr (carried.open (child.public_key, parent.secret_key), CompareOperator.EQ, "{\"type\":\"request\"}");
        var refused = false;
        try {
            carried.open (child.public_key, stranger.secret_key);
        } catch (LinkError e) {
            refused = true;
        }
        assert_true (refused);
        // Altered on the way
        var bytes = Base64.decode (carried.sealed_text);
        bytes[bytes.length - 1] ^= 1;
        carried.sealed_text = Base64.encode (bytes);
        refused = false;
        try {
            carried.open (child.public_key, parent.secret_key);
        } catch (LinkError e) {
            refused = true;
        }
        assert_true (refused);

        var dir = scratch;
        var box = new Mailbox (Path.build_filename (dir, "mailbox.json"));
        box.put (envelope, "node-child", 1000);
        box.put (envelope, "node-child", 1000);
        assert_cmpint (box.size, CompareOperator.EQ, 1);
        // Only its recipient gets it or can clear it
        assert_false (envelope.id in box.collect ("node-other"));
        assert_true (envelope.id in box.collect ("node-parent"));
        box.acknowledge ("node-other", { envelope.id });
        assert_cmpint (box.size, CompareOperator.EQ, 1);
        var again = new Mailbox (box.path);
        again.load (1001);
        assert_cmpint (again.size, CompareOperator.EQ, 1);
        again.acknowledge ("node-parent", { envelope.id });
        assert_cmpint (again.size, CompareOperator.EQ, 0);
        for (var i = 0; i < Mailbox.MAX_PER_SENDER; i++) {
            again.put (Envelope.seal ("x", "node-parent", "abc", parent.public_key, child.secret_key, 1000), "node-child", 1000);
        }
        refused = false;
        try {
            again.put (envelope, "node-child", 1000);
        } catch (LinkError e) {
            refused = true;
        }
        assert_true (refused);
        again.expire (1000 + MESSAGE_LIFETIME);
        assert_cmpint (again.size, CompareOperator.EQ, 0);
        FileUtils.unlink (box.path);
        DirUtils.remove (dir);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

void test_requests () {
    var store = new RequestStore ("/nonexistent/requests.json");
    var key = Grant.key_for ("a", "m", "/usr/bin/id -u");
    store.grants.add (new Grant () { uid = 1001, key = key, expires = 100 });
    assert_null (store.take_grant (1000, key, 10));
    assert_null (store.take_grant (1001, Grant.key_for ("a", "m", "/usr/bin/id -g"), 10));
    assert_null (store.take_grant (1001, key, 100));
    assert_nonnull (store.take_grant (1001, key, 10));
    assert_null (store.take_grant (1001, key, 10));
}

// The warning about an app that can get round the website filter travels with the request, and old messages have none
void test_request_warning () {
    var request = new Request () { kind = "install", message = "Firefox", warning = "web" };
    var builder = new Json.Builder ();
    request.write (builder);
    var copy = Request.read (builder.get_root ().get_object ());
    assert_cmpstr (copy.warning, CompareOperator.EQ, "web");
    var old = new Json.Object ();
    old.set_string_member ("kind", "install");
    assert_cmpstr (Request.read (old).warning, CompareOperator.EQ, "");
}

void test_android_apps () {
    assert_true (AndroidApps.valid ("org.mozilla.firefox"));
    foreach (unowned var bad in new string[] { "", "firefox", "a.b c", "../a.b", "a.b\n" }) {
        assert_false (AndroidApps.valid (bad));
    }
    var apps = AndroidApps.parse (
        "[{\"package\":\"a.b\",\"name\":\"One\\nTwo\\u202e\"},{\"package\":\"bad\"},{\"package\":\"c.d\"},3]");
    assert_cmpint (apps.length, CompareOperator.EQ, 2);
    assert_cmpstr (apps[0].name, CompareOperator.EQ, "OneTwo");
    assert_cmpstr (apps[1].name, CompareOperator.EQ, "c.d");
    assert_cmpint (AndroidApps.parse ("{}").length, CompareOperator.EQ, 0);
    assert_cmpint (AndroidApps.parse ("nonsense").length, CompareOperator.EQ, 0);
}

void test_week () {
    try {
        var directory = scratch;
        var week = new Family.Week (directory);
        // School days 7:00 to 20:00 with an hour, weekends 9:00 to 22:00 with three
        week.set_plan (1001, Variant.parse (new VariantType ("a{sv}"),
            "{'Scheduled': <true>, 'Budgeted': <true>, 'Weekdays': <(uint32 25200, uint32 72000, uint32 3600)>, " +
            "'Weekend': <(uint32 32400, uint32 79200, uint32 10800)>}"));

        // Kept over a restart
        week = new Family.Week (directory);
        assert_null (week.on (1002, new DateTime.local (2026, 12, 14, 12, 0, 0)));

        // 2026-12-17 is a Thursday: every day from there to the Monday differs
        uint[] starts = { 25200, 25200, 32400, 32400, 25200 };
        uint[] ends = { 72000, 79200, 79200, 72000, 72000 };
        uint[] daily = { 3600, 3600, 10800, 10800, 3600 };
        for (var i = 0; i < starts.length; i++) {
            var day = week.on (1001, new DateTime.local (2026, 12, 17 + i, 12, 0, 0));
            assert_true (day.scheduled);
            assert_true (day.budgeted);
            assert_true (day.start == starts[i]);
            assert_true (day.end == ends[i]);
            assert_true (day.daily == daily[i]);
        }

        // A Friday whose weekend end is before the school morning keeps its own end
        week.set_plan (1001, Variant.parse (new VariantType ("a{sv}"),
            "{'Scheduled': <true>, 'Budgeted': <false>, 'Weekdays': <(uint32 50000, uint32 72000, uint32 0)>, " +
            "'Weekend': <(uint32 1000, uint32 40000, uint32 0)>}"));
        assert_cmpuint (week.on (1001, new DateTime.local (2026, 12, 18, 12, 0, 0)).end, CompareOperator.EQ, 72000);

        foreach (unowned var bad in new string[] {
            "{'Scheduled': <true>}",
            "{'Scheduled': <true>, 'Budgeted': <false>, 'Weekdays': <(uint32 9, uint32 9, uint32 0)>, " +
            "'Weekend': <(uint32 0, uint32 9, uint32 0)>}"
        }) {
            try {
                week.set_plan (1001, Variant.parse (new VariantType ("a{sv}"), bad));
                assert_not_reached ();
            } catch (GLib.Error e) {
                assert_true (e is IOError.INVALID_ARGUMENT);
            }
        }

        week.set_plan (1001, Family.Week.none ());
        assert_cmpint (week.accounts ().length, CompareOperator.EQ, 0);
        FileUtils.remove (Path.build_filename (directory, "weekends.json"));
        DirUtils.remove (directory);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

private HashTable<string, Variant> report (string kind, string url, string title, string key = "") {
    var values = new HashTable<string, Variant> (str_hash, str_equal);
    values["verb"] = new Variant.string (kind == "video" ? "watched" : "visited");
    values["kind"] = new Variant.string (kind);
    values["url"] = new Variant.string (url);
    values["title"] = new Variant.string (title);
    values["app"] = new Variant.string ("com.oculusdesktop.Marquee");
    values["key"] = new Variant.string (key);
    return values;
}

private Json.Array events_of (Family.ActivityLog log, uint uid) {
    try {
        return OculusLink.parse_object (log.to_json_day (uid, "")).get_array_member ("events");
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

void test_activity () {
    try {
        var directory = scratch;
        var log = new Family.ActivityLog (directory);
        var now = new DateTime.now_utc ().to_unix ();
        assert_true (log.recording (1001));

        assert_true (log.add (1001, report ("video", "https://youtu.be/a", "Rockets", "k1"), now));
        var more = report ("video", "https://youtu.be/a", "Rockets", "k1");
        more["seconds"] = new Variant.uint32 (90);
        assert_true (log.add (1001, more, now + 100));
        assert_cmpuint (events_of (log, 1001).get_length (), CompareOperator.EQ, 1);
        var first = events_of (log, 1001).get_object_element (0);
        assert_cmpint64 (first.get_int_member ("seconds"), CompareOperator.EQ, 90);
        assert_true (first.get_int_member ("time") == now);

        // A file goes by name only, and apps and folders are not the parent's to see
        assert_true (log.add (1001, report ("file", "file:///home/kid/secret/plan.txt", "plan.txt"), now));
        assert_false (log.add (1001, report ("folder", "file:///home/kid", "kid"), now));
        assert_false (log.add (1001, report ("application", "application://x.desktop", "X"), now));
        assert_cmpstr (events_of (log, 1001).get_object_element (0).get_string_member ("url"), CompareOperator.EQ, "");
        assert_cmpuint (events_of (log, 1002).get_length (), CompareOperator.EQ, 0);

        // Only so many in a minute
        var kept = 0;
        for (var i = 0; i < 200; i++) {
            if (log.add (1001, report ("webpage", "https://example.org/%d".printf (i), "x\ny"), now + 1000)) {
                kept++;
            }
        }
        assert_cmpint (kept, CompareOperator.EQ, 120);
        assert_cmpstr (events_of (log, 1001).get_object_element (0).get_string_member ("title"), CompareOperator.EQ, "x y");

        // Off keeps what there was and takes nothing more, also after a restart
        log.set_recording (1001, false);
        log = new Family.ActivityLog (directory);
        assert_false (log.recording (1001));
        assert_false (log.add (1001, report ("webpage", "https://example.org/off", "off"), now + 2000));
        assert_cmpuint (events_of (log, 1001).get_length (), CompareOperator.EQ, 122);

        log.forget (1001);
        assert_true (log.recording (1001));
        assert_cmpuint (events_of (log, 1001).get_length (), CompareOperator.EQ, 0);
        FileUtils.remove (Path.build_filename (directory, "activity.json"));
        DirUtils.remove (directory);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
}

void test_access_host_steps () {
    var lines = Family.Access.lines ("""{"digest":"x","units":["x.service"],"extensions":["a.b.c"],
        "shares-folders":true,"changed":{"units":"changed"}}""");
    assert_cmpint (lines.length, CompareOperator.EQ, 3);
    assert_cmpstr (lines[0], CompareOperator.EQ, "Changed: Turns system services on and off: x.service");
    assert_cmpstr (lines[2], CompareOperator.EQ, "Makes folders you choose available to the app");
}

void test_access_system_software () {
    var lines = Family.Access.lines ("""{"digest":"x","readable":["{app.extra}"],"sysexts":["example_tool"],
        "owned-folders":["/var/lib/example-tool"],"changed":{"sysexts":"changed","owned-folders":"new"}}""");
    assert_cmpint (lines.length, CompareOperator.EQ, 3);
    assert_cmpstr (lines[0], CompareOperator.EQ, "Can read files in the parts of the app it downloaded");
    assert_cmpstr (lines[1], CompareOperator.EQ, "Changed: Adds software to the computer for everyone who uses it: example_tool");
    assert_cmpstr (lines[2], CompareOperator.EQ, "New: Keeps its own files on the computer, for all users: /var/lib/example-tool");
}

void test_access_hardware () {
    var lines = Family.Access.lines ("""{"digest":"x",
        "devices":[{"name":"l","description":"Control the lights","translations":{"de":"Licht"},
        "hid":["1209:0001","1209:0002"],"usb":[],"buses":["smbus"],"changed":"new"}],
        "services":[{"name":"m","system":true,"home":"none","network":false,"activation":["persistent"],"listen":[],
        "session-audio":true,"paths":["/etc/x:ro","/var/lib/y:rw"],"capabilities":["CAP_NET_ADMIN"]}]}""");
    assert_cmpint (lines.length, CompareOperator.EQ, 2);
    assert_true (lines[0].has_prefix ("New: Uses hardware directly (Control the lights): 2 models"));
    assert_true (lines[0].contains ("system management bus"));
    assert_true (lines[1].contains ("microphone"));
    assert_true (lines[1].contains ("can read files in /etc/x · can change files in /var/lib/y"));
    assert_true (lines[1].contains ("CAP_NET_ADMIN"));

    var long_facts = """{"devices":[{"description":"a","translations":{"de":"b"}}]}""";
    assert_false (Family.Access.untranslated (long_facts).contains ("translations"));
}

void test_access_features () {
    var facts = """{"digest":"x","services":[],"identify-callers":true,"verify-user":true,
                    "changed":{"verify-user":"new"}}""";
    var lines = Family.Access.lines (facts);
    assert_cmpint (lines.length, CompareOperator.EQ, 2);
    assert_true (lines[0].has_prefix ("Identify other apps"));
    assert_true (lines[1].has_prefix ("New: Ask to confirm"));
    assert_cmpstr (Family.Access.summary (facts), CompareOperator.EQ, "asks for access on this computer");
}

void test_access () {
    var facts = """{"digest":"%s","root-helper":true,"commands":["/usr/bin/true"],"host-mounts":false,
        "policies":[{"description":"Take snapshots","auth":"yes"}],
        "services":[{"name":"m","system":false,"home":"none","network":true,"activation":["dbus","timer"],
        "listen":[]}]}""".printf (string.nfill (64, 'a'));
    assert_true (Family.Access.digest (facts) == string.nfill (64, 'a'));
    assert_cmpstr (Family.Access.summary (facts), CompareOperator.EQ, "runs as administrator");
    var lines = Family.Access.lines (facts);
    assert_cmpint (lines.length, CompareOperator.EQ, 4);
    assert_cmpstr (lines[0], CompareOperator.EQ, "Runs its own program with more access than an app has");
    assert_true (lines[3].contains ("uses the network"));

    // In the reader's language where the app has it
    var translated = facts.replace ("\"auth\":\"yes\"",
                                    "\"auth\":\"yes\",\"translations\":{\"de\":\"Sichern\"}");
    Environment.set_variable ("LANGUAGE", "de", true);
    assert_cmpstr (Family.Access.lines (translated)[2], CompareOperator.EQ, "Sichern");
    assert_cmpstr (Family.Access.lines (Family.Access.untranslated (translated))[2], CompareOperator.EQ, "Take snapshots");
    Environment.set_variable ("LANGUAGE", "en", true);
    assert_cmpstr (Family.Access.lines (translated)[2], CompareOperator.EQ, "Take snapshots");

    // What cannot be listed is said, never dropped
    assert_cmpint (Family.Access.lines (Family.Access.UNLISTED).length, CompareOperator.EQ, 1);
    assert_cmpstr (Family.Access.digest (Family.Access.UNLISTED), CompareOperator.EQ, "");
    assert_cmpint (Family.Access.lines ("").length, CompareOperator.EQ, 0);
    assert_cmpstr (Family.Access.summary (""), CompareOperator.EQ, "");

    var request = new Family.Request () { id = "a", access = facts };
    var builder = new Json.Builder ();
    request.write (builder);
    assert_true (Family.Request.read (builder.get_root ().get_object ()).access == facts);
}

int main (string[] args) {
    Test.init (ref args);
    var suite = new TestSuite ("family");
    Sodium.init ();
    suite.add (new TestCase ("signatures", scratch_up, test_signatures, scratch_down));
    suite.add (new TestCase ("replays", scratch_up, test_replays, scratch_down));
    suite.add (new TestCase ("store", scratch_up, test_store, scratch_down));
    suite.add (new TestCase ("sites", scratch_up, test_sites, scratch_down));
    suite.add (new TestCase ("revision", scratch_up, test_revision, scratch_down));
    suite.add (new TestCase ("mail", scratch_up, test_mail, scratch_down));
    suite.add (new TestCase ("requests", scratch_up, test_requests, scratch_down));
    suite.add (new TestCase ("request-warning", scratch_up, test_request_warning, scratch_down));
    suite.add (new TestCase ("android-apps", scratch_up, test_android_apps, scratch_down));
    suite.add (new TestCase ("week", scratch_up, test_week, scratch_down));
    suite.add (new TestCase ("activity", scratch_up, test_activity, scratch_down));
    suite.add (new TestCase ("access-host-steps", scratch_up, test_access_host_steps, scratch_down));
    suite.add (new TestCase ("access-system-software", scratch_up, test_access_system_software, scratch_down));
    suite.add (new TestCase ("access-hardware", scratch_up, test_access_hardware, scratch_down));
    suite.add (new TestCase ("access", scratch_up, test_access, scratch_down));
    suite.add (new TestCase ("access-features", scratch_up, test_access_features, scratch_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
