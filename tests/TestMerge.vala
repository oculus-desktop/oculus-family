using Family;
using OculusLink;

class FakeOps : Object, AccountOps {
    public string[] merged = {};
    public async void merge (string keep, string drop) throws GLib.Error {
        merged += "%s<-%s".printf (keep, drop);
    }
}

Store fresh (out Link a, out Link b, out KeyPair ka, out KeyPair kb) {
    var store = new Store (Path.build_filename (scratch, "links.json"));
    ka = KeyPair.signing ();
    kb = KeyPair.signing ();
    a = new Link () { id = "aa", parent = true, device_id = "n-deck", tailnet_user = "j@x", account = "parent-justin",
                      peer_sign_key = ka.public_key, created = 100 };
    b = new Link () { id = "bb", parent = true, device_id = "n-shed", tailnet_user = "j@x", account = "parent-justin-2",
                      peer_sign_key = kb.public_key, created = 200 };
    store.links.add (a);
    store.links.add (b);
    return store;
}

Json.Object message_of (MergeRecord record, string sign_a, string sign_b) throws GLib.Error {
    return parse_object (MergeMessage.build (record, sign_a, sign_b));
}

MergeRecord record_for (int64 now) {
    return new MergeRecord () { pairing = "p1", device = "n-child", link_a = "aa", link_b = "bb", nonce = random_id (), created = now };
}

void run (AsyncReadyCallback cb) {
}

void test_merge () {
    Link a, b;
    KeyPair ka, kb;
    var store = fresh (out a, out b, out ka, out kb);
    var ops = new FakeOps ();
    var merger = new AccountMerger (store, ops);
    var loop = new MainLoop ();
    var now = (int64) 1000;
    string kept = "?";
    try {
        var message = message_of (record_for (now), ka.secret_key, kb.secret_key);
        merger.apply.begin (a, message, "n-child", now, (o, r) => {
            try {
                kept = merger.apply.end (r);
            } catch (GLib.Error e) {
                kept = "error " + e.message;
            }
            loop.quit ();
        });
        loop.run ();
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    assert_cmpstr (kept, CompareOperator.EQ, "parent-justin");
    assert_cmpint (ops.merged.length, CompareOperator.EQ, 1);
    assert_cmpstr (ops.merged[0], CompareOperator.EQ, "parent-justin<-parent-justin-2");
    assert_cmpstr (b.account, CompareOperator.EQ, "parent-justin");
}

string attempt (AccountMerger merger, Link via, Json.Object message, string device, int64 now) {
    var loop = new MainLoop ();
    var result = "";
    merger.apply.begin (via, message, device, now, (o, r) => {
        try {
            result = "ok " + merger.apply.end (r);
        } catch (GLib.Error e) {
            result = e.message;
        }
        loop.quit ();
    });
    loop.run ();
    return result;
}

void test_refusals () {
    Link a, b;
    KeyPair ka, kb;
    var store = fresh (out a, out b, out ka, out kb);
    var ops = new FakeOps ();
    var merger = new AccountMerger (store, ops);
    var now = (int64) 1000;
    try {
        // One parent alone cannot do it
        var other = KeyPair.signing ();
        assert_true ("agree" in attempt (merger, a, message_of (record_for (now), ka.secret_key, other.secret_key), "n-child", now));
        // Meant for another computer
        assert_true ("Not meant" in attempt (merger, a, message_of (record_for (now), ka.secret_key, kb.secret_key), "n-other", now));
        // Not carried by one of the two links
        var c = new Link () { id = "cc", parent = true, tailnet_user = "j@x", account = "parent-other" };
        store.links.add (c);
        assert_true ("Not sent" in attempt (merger, c, message_of (record_for (now), ka.secret_key, kb.secret_key), "n-child", now));
        // Two different people
        b.tailnet_user = "someone@else";
        assert_true ("same person" in attempt (merger, a, message_of (record_for (now), ka.secret_key, kb.secret_key), "n-child", now));
        b.tailnet_user = "j@x";
        // Old
        assert_true ("current" in attempt (merger, a, message_of (record_for (now - 30 * 24 * 3600), ka.secret_key, kb.secret_key), "n-child", now));
        // A record naming a link that is not there
        var bad = record_for (now);
        bad.link_b = "zz";
        assert_true ("Not parents" in attempt (merger, a, message_of (bad, ka.secret_key, kb.secret_key), "n-child", now));
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    assert_cmpint (ops.merged.length, CompareOperator.EQ, 0);
    // Already one account: nothing to do
    b.account = a.account;
    try {
        assert_cmpstr (attempt (merger, a, message_of (record_for (now), ka.secret_key, kb.secret_key), "n-child", now),
                       CompareOperator.EQ, "ok ");
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    assert_cmpint (ops.merged.length, CompareOperator.EQ, 0);
}

class Direct : Object, PeerCaller {
    public MergeExchange other;
    public int uid;
    public async Json.Object call (Json.Object request) throws GLib.Error {
        return parse_object (other.answer (uid, request, 1000));
    }
}

class Collect : Object, MessageSender {
    public string text = "";
    public Link? via = null;
    public void send_text (Link link, string payload) {
        via = link;
        text = payload;
    }
}

void test_exchange () {
    // The child's computer
    var child = fresh_store ();
    var ka = KeyPair.signing ();
    var kb = KeyPair.signing ();
    // What each parent computer holds: its end of the link
    var deck = fresh_store ();
    var shed = fresh_store ();
    var deck_link = new Link () { id = "aa", device_id = "n-child", owner_uid = 1000, my_sign_public = ka.public_key,
                                  my_sign_secret = ka.secret_key };
    var shed_link = new Link () { id = "bb", device_id = "n-child", owner_uid = 1000, my_sign_public = kb.public_key,
                                  my_sign_secret = kb.secret_key };
    deck.links.add (deck_link);
    shed.links.add (shed_link);
    child.links.add (new Link () { id = "aa", parent = true, tailnet_user = "j@x", account = "parent-justin",
                                   peer_sign_key = ka.public_key, created = 1 });
    child.links.add (new Link () { id = "bb", parent = true, tailnet_user = "j@x", account = "parent-justin-2",
                                   peer_sign_key = kb.public_key, created = 2 });

    var caller = new Direct () { other = new MergeExchange (shed), uid = 1000 };
    var collect = new Collect ();
    var loop = new MainLoop ();
    int sent = -1;
    new MergeExchange (deck).start.begin (1000, "p1", caller, collect, 1000, (o, r) => {
        try {
            sent = new MergeExchange (deck).start.end (r);
        } catch (GLib.Error e) {
            error ("%s", e.message);
        }
        loop.quit ();
    });
    loop.run ();
    assert_cmpint (sent, CompareOperator.EQ, 1);
    assert_cmpstr (collect.via.id, CompareOperator.EQ, "aa");

    // What the child does with it
    var ops = new FakeOps ();
    var merger = new AccountMerger (child, ops);
    string result = "";
    try {
        result = attempt (merger, child.find ("aa"), parse_object (collect.text), "n-child", 1000);
    } catch (GLib.Error e) {
        error ("%s", e.message);
    }
    assert_cmpstr (result, CompareOperator.EQ, "ok parent-justin");
    assert_cmpstr (child.find ("bb").account, CompareOperator.EQ, "parent-justin");

    // The other computer refuses to sign for a link that is not its own, or an old record
    var exchange = new MergeExchange (shed);
    var ask = new Json.Object ();
    ask.set_string_member ("op", "merge-sign");
    var record = record_for (1000);
    record.device = "n-child";
    record.link_b = "zz";
    ask.set_string_member ("record", record.to_text ());
    try {
        exchange.answer (1000, ask, 1000);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    record.link_b = "bb";
    record.created = 1000 - 3600;
    ask.set_string_member ("record", record.to_text ());
    try {
        exchange.answer (1000, ask, 1000);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
    // Another account of that computer cannot be spoken for
    record.created = 1000;
    ask.set_string_member ("record", record.to_text ());
    try {
        exchange.answer (1001, ask, 1000);
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.REFUSED);
    }
}

Store fresh_store () {
    // Beside the first store's, not over it
    return new Store (Path.build_filename (scratch, "other-links.json"));
}

int main (string[] args) {
    Test.init (ref args);
    var suite = new TestSuite ("merge");
    suite.add (new TestCase ("merge", scratch_up, test_merge, scratch_down));
    suite.add (new TestCase ("refusals", scratch_up, test_refusals, scratch_down));
    suite.add (new TestCase ("exchange", scratch_up, test_exchange, scratch_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
