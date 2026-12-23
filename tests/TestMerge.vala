using Family;
using OculusLink;

class FakeOps : Object, AccountOps {
    public string[] merged = {};
    public async void merge (string keep, string drop) throws GLib.Error {
        merged += "%s<-%s".printf (keep, drop);
    }
}

Store fresh (out Link a, out Link b, out KeyPair ka, out KeyPair kb) {
    Store store;
    try {
        store = new Store (Path.build_filename (DirUtils.make_tmp ("merge-XXXXXX"), "links.json"));
    } catch (FileError e) {
        error ("%s", e.message);
    }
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

int main (string[] args) {
    Test.init (ref args);
    Test.add_func ("/merge/merge", test_merge);
    Test.add_func ("/merge/refusals", test_refusals);
    return Test.run ();
}
