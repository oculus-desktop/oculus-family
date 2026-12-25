using Family;
using OculusLink;

AiPolicy fresh () {
    return new AiPolicy (Path.build_filename (scratch, "ai"));
}

void test_unrestricted_until_supervised () {
    var policy = fresh ();
    // No file: nobody restricts the account
    assert_null (policy.read (1000));
    assert_true (policy.allows (1000, "ask"));
}

void test_nothing_allowed_by_default () {
    var policy = fresh ();
    try {
        policy.write (1000, {});
    } catch (GLib.Error e) {
        assert_not_reached ();
    }
    var list = policy.read (1000);
    assert_nonnull (list);
    assert_cmpint (list.length, CompareOperator.EQ, 0);
    foreach (unowned var feature in AiPolicy.FEATURES) {
        assert_false (policy.allows (1000, feature));
    }
    // Another account is not touched
    assert_true (policy.allows (1001, "ask"));
}

/* Installing a coding agent downloads and runs someone else's program, so it is a feature of its own: allowing the agent
 * launcher does not allow it */
void test_installing_agents_is_separate () {
    var policy = fresh ();
    try {
        policy.write (1000, { "agents" });
    } catch (GLib.Error e) {
        assert_not_reached ();
    }
    assert_true (policy.allows (1000, "agents"));
    assert_false (policy.allows (1000, "agent-installs"));
    try {
        assert_true (policy.allow (1000, "agent-installs"));
    } catch (GLib.Error e) {
        assert_not_reached ();
    }
    assert_true (policy.allows (1000, "agent-installs"));
}

void test_allow_each_feature () {
    var policy = fresh ();
    try {
        policy.write (1000, {});
        assert_true (policy.allow (1000, "downloads"));
        assert_false (policy.allow (1000, "downloads"));
        assert_true (policy.allows (1000, "downloads"));
        assert_false (policy.allows (1000, "ask"));
        policy.allow (1000, "ask");
        assert_cmpstr (string.joinv (",", policy.read (1000)), CompareOperator.EQ, "ask,downloads");
        // Cloud providers are their own feature, off until a parent allows them
        assert_false (policy.allows (1000, "cloud"));
        assert_true (policy.allow (1000, "cloud"));
        assert_cmpstr (string.joinv (",", policy.read (1000)), CompareOperator.EQ, "ask,downloads,cloud");
        policy.allow (1000, "nonsense");
        assert_not_reached ();
    } catch (LinkError e) {
        assert_true (e is LinkError.INVALID);
    } catch (GLib.Error e) {
        assert_not_reached ();
    }
}

void test_junk_and_release () {
    var policy = fresh ();
    try {
        policy.write (1000, { "agents", "bogus", "agents", "ask" });
        assert_cmpstr (string.joinv (",", policy.read (1000)), CompareOperator.EQ, "ask,agents");
        // Anything a person could append is ignored; the file is root's, so this only guards against damage
        FileUtils.set_contents (policy.path (1000), "# x\nask\n  creative \nfoo\n");
        assert_cmpstr (string.joinv (",", policy.read (1000)), CompareOperator.EQ, "ask,creative");
        // The file is world readable (the account's own services read it) and not writable
        Posix.Stat info;
        Posix.stat (policy.path (1000), out info);
        assert_cmpuint ((uint) (info.st_mode & 0777), CompareOperator.EQ, 0644);
        // Unreadable must not mean unrestricted
        policy.release (1000);
        assert_null (policy.read (1000));
    } catch (GLib.Error e) {
        assert_not_reached ();
    }
}

void test_blocks () {
    string[] refs = { "app/com.oculusdesktop.Drift/x86_64/stable", "app/org.example.Other/x86_64/stable",
                      "app/com.oculusdesktop.Atelier/x86_64/stable" };
    // Nothing allowed: the agent launcher and the creative apps that are there
    var all = AiPolicy.blocks_for ({}, refs);
    assert_cmpstr (string.joinv (",", all), CompareOperator.EQ,
                   "/usr/bin/oculus-agent,app/com.oculusdesktop.Drift/x86_64/stable,app/com.oculusdesktop.Atelier/x86_64/stable");
    assert_cmpint (AiPolicy.blocks_for ({ "creative" }, refs).length, CompareOperator.EQ, 1);
    assert_cmpint (AiPolicy.blocks_for ({ "agents" }, refs).length, CompareOperator.EQ, 2);
    assert_cmpint (AiPolicy.blocks_for ({ "creative", "agents" }, refs).length, CompareOperator.EQ, 0);
    // Chat and downloads block no program
    assert_cmpint (AiPolicy.blocks_for ({ "ask", "downloads" }, refs).length, CompareOperator.EQ, 3);
    assert_cmpstr (AiPolicy.feature_of ("/usr/bin/oculus-agent"), CompareOperator.EQ, "agents");
    assert_cmpstr (AiPolicy.feature_of ("app/com.oculusdesktop.Cabinet/x86_64/stable"), CompareOperator.EQ, "creative");
    assert_cmpstr (AiPolicy.feature_of ("app/org.example.Other/x86_64/stable"), CompareOperator.EQ, "");
    assert_cmpstr (AiPolicy.feature_of ("/usr/bin/bash"), CompareOperator.EQ, "");
}

public int main (string[] args) {
    Test.init (ref args);
    var suite = new TestSuite ("family-ai");
    suite.add (new TestCase ("unrestricted", scratch_up, test_unrestricted_until_supervised, scratch_down));
    suite.add (new TestCase ("default-off", scratch_up, test_nothing_allowed_by_default, scratch_down));
    suite.add (new TestCase ("allow", scratch_up, test_allow_each_feature, scratch_down));
    suite.add (new TestCase ("installing-agents", scratch_up, test_installing_agents_is_separate, scratch_down));
    suite.add (new TestCase ("file", scratch_up, test_junk_and_release, scratch_down));
    suite.add (new TestCase ("blocks", scratch_up, test_blocks, scratch_down));
    TestSuite.get_root ().add_suite ((owned) suite);
    return Test.run ();
}
