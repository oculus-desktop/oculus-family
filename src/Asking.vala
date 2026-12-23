/* "Ask a parent": the requests a supervised account makes here and the answers to them, and, on a parent's computer,
 * the requests received and their answers. */
namespace Family {
    using OculusLink;

    public class Asking : Object, MessageSender {
        public signal void changed ();

        private Store store;
        private Tailnet tailnet;
        private DBusConnection bus;
        private WebFilters web_filters;
        private TimeKeeper time_keeper;
        private AppBlocks app_blocks;
        private Courier courier;
        private Monitor? monitor = null;
        private bool starting_monitor = false;
        private RequestStore requests;
        /* Which password prompts each request group would answer */
        private HashTable<string, string> prompts = new HashTable<string, string> (str_hash, str_equal);
        private string my_device = "";
        private AiPolicy ai_policy = new AiPolicy ();
        private AccountMerger merger;

        public Mailbox mailbox { get; private set; }
        public bool relaying { get; private set; }
        private string relay_off;

        public Asking (Store store, Tailnet tailnet, Client client, DBusConnection bus, WebFilters web_filters,
                       TimeKeeper time_keeper,
                       AppBlocks app_blocks, string directory) {
            this.store = store;
            this.tailnet = tailnet;
            this.bus = bus;
            this.web_filters = web_filters;
            this.time_keeper = time_keeper;
            this.app_blocks = app_blocks;
            merger = new AccountMerger (store, new RealAccountOps ());
            courier = new Courier (tailnet, client);
            courier.received.connect ((envelope) => accept.begin (envelope));
            requests = new RequestStore (Path.build_filename (directory, "requests.json"));
            requests.load ();
            mailbox = new Mailbox (Path.build_filename (directory, "mailbox.json"));
            mailbox.load (now ());
            relay_off = Path.build_filename (directory, "relay-off");
            relaying = !FileUtils.test (relay_off, FileTest.EXISTS);
        }

        private static int64 now () {
            return new DateTime.now_utc ().to_unix ();
        }

        /* Sends again what had not been answered, or whose answer may not have arrived, before a restart */
        public async void start () {
            yield watch ();
            foreach (var request in requests.requests) {
                var link = store.find (request.link);
                if (link == null) {
                    continue;
                }
                if (!request.incoming && request.state == "waiting") {
                    send_request (link, request);
                } else if (request.incoming && request.state != "waiting") {
                    send_answer (link, request);
                }
            }
        }

        /* Password prompts are only watched on a computer a parent manages */
        public async void watch () {
            if (!store.managed () || monitor != null || starting_monitor) {
                return;
            }
            starting_monitor = true;
            var next = new Monitor ();
            try {
                yield next.start (bus);
                monitor = next;
            } catch (GLib.Error e) {
                warning ("Cannot watch for password prompts: %s", e.message);
            }
            starting_monitor = false;
        }

        public async void tick () {
            yield watch ();
            if (requests.expire (now ())) {
                commit ();
            }
            mailbox.expire (now ());
            if (store.links.size > 0) {
                yield courier.collect ();
                yield courier.deliver ();
            }
        }

        public void change_relaying (bool enabled) throws GLib.Error {
            if (enabled) {
                FileUtils.unlink (relay_off);
            } else {
                FileUtils.set_contents (relay_off, "");
            }
            relaying = enabled;
        }

        public void forget_link (string link) {
            requests.forget_link (link);
            commit ();
        }

        private void commit () {
            requests.save ();
            changed ();
        }

        /* ---- Messages ---- */

        /* A message handed to this computer: its own, or one to hold for another device */
        public async void deposit (Envelope envelope, string sender) throws GLib.Error {
            if (envelope.to == yield device ()) {
                yield accept (envelope);
            } else if (relaying) {
                mailbox.put (envelope, sender, now ());
            } else {
                throw new LinkError.REFUSED ("This device does not hold messages");
            }
        }

        private async string device () throws GLib.Error {
            if (my_device == "") {
                Peer self;
                string[] ips;
                string state;
                yield tailnet.status (out self, out ips, out state);
                my_device = self.id;
            }
            return my_device;
        }

        private async void accept (Envelope envelope) {
            var link = store.find (envelope.link);
            if (link == null) {
                return;
            }
            try {
                // Only the other side of the link can have sealed this
                var message = parse_object (envelope.open (link.peer_box_key, link.my_box_secret));
                var type = str (message, "type");
                if (link.parent && type == "answer") {
                    yield answered (link, str (message, "id"), message.get_boolean_member ("approve"));
                } else if (link.parent && type == "merge-account") {
                    // Two parent computers of one person agree to share one account here
                    var kept = yield merger.apply (link, message, yield device (), now ());
                    if (kept != "") {
                        commit ();
                    }
                } else if (!link.parent && type == "request") {
                    received (link, Request.read (message.get_object_member ("request")));
                } else if (!link.parent && type == "withdraw") {
                    var request = requests.find (str (message, "id"), true);
                    if (request != null && request.link == link.id && request.state == "waiting") {
                        requests.requests.remove (request);
                        commit ();
                    }
                }
            } catch (GLib.Error e) {
                warning ("Ignored a message: %s", e.message);
            }
        }

        /* A finished message for the supervised computer of `link`, sealed to it and given to the courier */
        public void send_text (Link link, string payload) {
            try {
                courier.send (Envelope.seal (payload, link.device_id, link.id, link.peer_box_key, link.my_box_secret,
                                             now ()));
            } catch (GLib.Error e) {
                warning ("Could not send to %s: %s", link.device_name, e.message);
            }
        }

        private void send (Link link, Json.Builder builder) {
            try {
                courier.send (Envelope.seal (to_json (builder.get_root ()), link.device_id, link.id, link.peer_box_key,
                                             link.my_box_secret, now ()));
            } catch (GLib.Error e) {
                warning ("Could not send to %s: %s", link.device_name, e.message);
            }
        }

        private void send_request (Link link, Request request) {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("type").add_string_value ("request");
            builder.set_member_name ("request");
            request.write (builder);
            builder.end_object ();
            send (link, builder);
        }

        private void send_answer (Link link, Request request) {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("type").add_string_value ("answer");
            builder.set_member_name ("id").add_string_value (request.id);
            builder.set_member_name ("approve").add_boolean_value (request.state != "declined");
            builder.end_object ();
            send (link, builder);
        }

        private void send_withdrawal (Link link, string id) {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("type").add_string_value ("withdraw");
            builder.set_member_name ("id").add_string_value (id);
            builder.end_object ();
            send (link, builder);
        }

        /* ---- The child's computer ---- */

        private static string user_name (int uid) {
            unowned var entry = Posix.getpwuid ((Posix.uid_t) uid);
            return entry != null ? entry.pw_name : "";
        }

        private Gee.ArrayList<Link> parents_of (int uid) {
            var user = user_name (uid);
            var parents = new Gee.ArrayList<Link> ();
            foreach (var link in store.links) {
                if (link.parent && user in link.users) {
                    parents.add (link);
                }
            }
            return parents;
        }

        /* The newest request of this account for the same thing */
        private Request? latest (int uid, string kind, string action, string detail) {
            for (var i = requests.requests.size - 1; i >= 0; i--) {
                var request = requests.requests[i];
                if (!request.incoming && request.uid == uid && request.kind == kind && request.action == action
                    && request.detail == detail) {
                    return request;
                }
            }
            return null;
        }

        /* One request to each parent; the first to answer settles it */
        private string ask (int uid, string person, string kind, string action, string message, string detail,
                            CatalogEntry? app = null) throws LinkError {
            var existing = latest (uid, kind, action, detail);
            // An app that asks for something else by now is a new question
            if (existing != null && existing.state == "waiting" && existing.access == (app != null ? app.access : "")) {
                return existing.group;
            }
            var group = random_id ();
            foreach (var link in parents_of (uid)) {
                var request = new Request () {
                    id = random_id (), group = group, link = link.id, user = user_name (uid), person = person,
                    kind = kind, action = action, message = message, detail = detail, uid = uid,
                    created = now (), expires = now () + MESSAGE_LIFETIME
                };
                if (app != null) {
                    request.age = app.age;
                    request.over = app.over;
                    request.icon = app.icon;
                    request.warning = app.warning;
                    request.access = app.access;
                }
                var parts = detail.split ("/");
                if (kind == "install" && parts.length == 4 && parts[0] == "app"
                    && FileUtils.test ("/var/lib/flatpak/app/" + parts[1], FileTest.IS_DIR)) {
                    // "yes" for a newer version with more access, "allow" for someone else's use of what is there
                    request.upgrade = app != null && app.access.contains ("\"changed\":{") ? "yes" : "allow";
                }
                if (!requests.add (request)) {
                    throw new LinkError.REFUSED (_("Too many requests are waiting for an answer."));
                }
                send_request (link, request);
            }
            commit ();
            return group;
        }

        private Request? in_group (string group) {
            foreach (var request in requests.requests) {
                if (!request.incoming && request.group == group) {
                    return request;
                }
            }
            return null;
        }

        /* What the password prompt `cookie`, shown to `uid`, can offer: "none", "ask", "waiting", "approved" or
         * "declined". A permission given earlier for the same thing is used up here. */
        public async string prepare_prompt (int uid, string cookie) throws GLib.Error {
            var parents = parents_of (uid);
            if (parents.size == 0) {
                return "none";
            }
            var group = prompts[cookie];
            if (group != null) {
                var request = in_group (group);
                if (request != null && request.uid == uid) {
                    return request.state == "done" ? "approved" : request.state;
                }
            }

            yield watch ();
            if (monitor == null) {
                return "none";
            }
            // polkitd's call to the agent may reach the monitor after the agent reaches us
            for (var i = 0; i < 20 && monitor.prompts[cookie] == null; i++) {
                Timeout.add (100, prepare_prompt.callback);
                yield;
            }
            var prompt = monitor.prompts[cookie];
            if (prompt == null || prompt.uid != uid) {
                return "none";
            }

            var grant = requests.take_grant (uid, Grant.key_for (prompt.action, prompt.message, prompt.detail), now ());
            if (grant != null) {
                requests.save ();
                var link = store.find (grant.link);
                if (link != null && yield complete (prompt, link)) {
                    return "approved";
                }
            }

            var offered = false;
            foreach (var link in parents) {
                offered = offered || admin_offered (prompt, link);
            }
            if (!offered) {
                return "none";
            }
            var waiting = latest (uid, "prompt", prompt.action, prompt.detail);
            if (waiting != null && waiting.state == "waiting" && waiting.message == prompt.message) {
                prompts[cookie] = waiting.group;
                return "waiting";
            }
            return "ask";
        }

        public async void ask_permission (int uid, string person, string cookie) throws GLib.Error {
            var state = yield prepare_prompt (uid, cookie);
            if (state != "ask") {
                return;
            }
            var prompt = monitor.prompts[cookie];
            if (prompt != null) {
                prompts[cookie] = ask (uid, person, "prompt", prompt.action, prompt.message, prompt.detail);
                changed ();
            }
        }

        private static bool admin_offered (Prompt prompt, Link link) {
            unowned var entry = Posix.getpwnam (link.account);
            if (entry == null) {
                return false;
            }
            foreach (var uid in prompt.identities) {
                if (uid == (int) entry.pw_uid) {
                    return true;
                }
            }
            return false;
        }

        /* Answers polkit as the parent's administrator account, which only root may do */
        private async bool complete (Prompt prompt, Link link) {
            if (!admin_offered (prompt, link)) {
                return false;
            }
            unowned var entry = Posix.getpwnam (link.account);
            var details = new VariantBuilder (new VariantType ("a{sv}"));
            details.add ("{sv}", "uid", new Variant.uint32 ((uint32) entry.pw_uid));
            var identity = new Variant.tuple ({ new Variant.string ("unix-user"), details.end () });
            try {
                yield bus.call ("org.freedesktop.PolicyKit1", "/org/freedesktop/PolicyKit1/Authority",
                                "org.freedesktop.PolicyKit1.Authority", "AuthenticationAgentResponse2",
                                new Variant.tuple ({ new Variant.uint32 (prompt.uid), new Variant.string (prompt.cookie),
                                                     identity }),
                                null, DBusCallFlags.NONE, -1);
            } catch (GLib.Error e) {
                debug ("The prompt is gone: %s", e.message);
                return false;
            }
            monitor.prompts.remove (prompt.cookie);
            return true;
        }

        public bool supervises (int uid) {
            return parents_of (uid).size > 0;
        }

        public async void ask_website (int uid, string person, string host) throws GLib.Error {
            var name = SiteRules.normalize (host);
            var reason = name == "" ? "" : yield web_filters.reason ((uid_t) uid, name);
            if (parents_of (uid).size == 0) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            if (reason == "") {
                throw new LinkError.INVALID (_("That website isn’t blocked."));
            }
            ask (uid, person, "website", "", reason, name);
        }

        public string website_request (int uid, string host) {
            if (parents_of (uid).size == 0) {
                return "none";
            }
            var request = latest (uid, "website", "", SiteRules.normalize (host));
            return request != null ? request.state : "";
        }

        /* The answer to the latest request for more time: "" if there is none */
        public string time_request (int uid) {
            for (var i = requests.requests.size - 1; i >= 0; i--) {
                var request = requests.requests[i];
                if (!request.incoming && request.uid == uid && request.kind == "time") {
                    return request.state;
                }
            }
            return "";
        }

        /* `detail` is the minutes (0: the rest of the day) and the day they are for */
        public async void ask_time (int uid, string person, int minutes) throws GLib.Error {
            if (parents_of (uid).size == 0 || !(minutes == 0 || minutes == 15 || minutes == 30 || minutes == 60)) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            var day = new DateTime.now_local ().format ("%F");
            ask (uid, person, "time", "", "", "%d|%s".printf (minutes, day));
        }

        /* A parent is asked to allow one AI feature (see AiPolicy.FEATURES) for this account */
        public async void ask_ai (int uid, string person, string feature) throws GLib.Error {
            if (parents_of (uid).size == 0 || !(feature in AiPolicy.FEATURES) || ai_policy.allows ((uint) uid, feature)) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            ask (uid, person, "ai", feature, "", feature);
        }

        /* The answer to the latest request for an AI feature: "" if there is none */
        public string ai_request (int uid, string feature) {
            var request = latest (uid, "ai", feature, feature);
            return request != null ? request.state : "";
        }

        public async void ask_app (int uid, string person, string key, string name) throws GLib.Error {
            if (parents_of (uid).size == 0) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            ask (uid, person, "app", "", name, key);
        }

        /* The name is the asker's own word, so the package, which is what gets allowed, is always shown with it */
        public async void ask_android_install (int uid, string person, string package, string name)
            throws GLib.Error {
            if (parents_of (uid).size == 0 || !AndroidApps.valid (package)) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            var clean = AndroidApps.clean_name (name);
            var shown = clean == "" || clean == package ? package : "%s (%s)".printf (clean, package);
            ask (uid, person, "install", "android", shown, AndroidApps.PREFIX + package);
        }

        public async void ask_install (int uid, string person, string app_ref, string remote) throws GLib.Error {
            if (parents_of (uid).size == 0
                || !Regex.match_simple ("^app/[A-Za-z0-9_][A-Za-z0-9._-]*/[A-Za-z0-9_]+/[A-Za-z0-9_][A-Za-z0-9._-]*$", app_ref)
                || !Regex.match_simple ("^[A-Za-z0-9_][A-Za-z0-9._-]*$", remote)) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            // What the parent reads comes from the system's own remote, not from whoever is asking.
            // (Not `remote-info`: an OCI remote such as ours refuses that)
            var list = new Subprocess.newv ({ "flatpak", "remote-ls", "--system", "--columns=ref,name", remote },
                                            SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_SILENCE);
            string? output;
            yield list.communicate_utf8_async (null, null, out output, null);
            foreach (unowned var line in (output ?? "").split ("\n")) {
                var columns = line.split ("\t");
                if (columns.length > 1 && columns[0].strip () == app_ref) {
                    Mct.AppFilter? filter = null;
                    try {
                        filter = yield new Mct.Manager (yield Bus.get (BusType.SYSTEM)).get_app_filter_async (
                            uid, Mct.ManagerGetValueFlags.NONE, null);
                    } catch (GLib.Error e) {
                        debug ("No app filter: %s", e.message);
                    }
                    var app = new CatalogEntry (remote, app_ref, filter);
                    yield mark_changes (app, app_ref.split ("/")[1], uid);
                    var name = columns[1].strip ();
                    var summary = Access.summary (app.access);
                    ask (uid, person, "install", remote, summary == "" ? name : "%s (%s)".printf (name, summary),
                         app_ref, app);
                    return;
                }
            }
            throw new LinkError.INVALID (_("That app is not available."));
        }

        /* For an update that was held back, what it adds: taken from the host's copy of the version Flatpak refused,
         * and only when that is what the catalog describes */
        private async void mark_changes (CatalogEntry app, string app_id, int uid) {
            if (Access.digest (app.access) == ""
                || !FileUtils.test ("/var/lib/flatpak/app/" + app_id, FileTest.IS_DIR)) {
                return;
            }
            try {
                var bus = yield Bus.get (BusType.SYSTEM);
                var reply = yield bus.call ("com.oculusdesktop.AppServices", "/com/oculusdesktop/AppServices",
                                            "com.oculusdesktop.AppServices", "ReviewFor",
                                            new Variant ("(su)", app_id, (uint) uid), new VariantType ("(s)"),
                                            DBusCallFlags.NONE, -1);
                var marked = reply.get_child_value (0).get_string ();
                if (marked.length > Access.MAX_LENGTH) {
                    marked = Access.untranslated (marked);
                }
                if (marked.length <= Access.MAX_LENGTH && Access.digest (marked) == Access.digest (app.access)) {
                    app.access = marked;
                }
            } catch (GLib.Error e) {
                debug ("Could not compare %s with what was allowed: %s", app_id, e.message);
            }
        }

        private async void answered (Link link, string id, bool approve) throws GLib.Error {
            var request = requests.find (id, false);
            // Once: anything else is a repeat
            if (request == null || request.link != link.id || request.state != "waiting") {
                return;
            }
            request.state = approve ? "approved" : "declined";
            // The other parents need not answer any more
            foreach (var other in requests.requests.to_array ()) {
                if (other != request && !other.incoming && other.group == request.group) {
                    var parent = store.find (other.link);
                    if (parent != null) {
                        send_withdrawal (parent, other.id);
                    }
                    requests.requests.remove (other);
                }
            }
            // Announced only once it is known what became of it
            if (!approve) {
                commit ();
                return;
            }

            if (request.kind == "prompt") {
                var completed = false;
                prompts.foreach ((cookie, group) => {
                    if (group == request.group && monitor != null && monitor.prompts[cookie] != null) {
                        completed = true;
                    }
                });
                if (completed) {
                    completed = false;
                    foreach (var cookie in prompts.get_keys_as_array ()) {
                        var prompt = prompts[cookie] == request.group ? monitor.prompts[cookie] : null;
                        if (prompt != null && prompt.uid == request.uid && yield complete (prompt, link)) {
                            completed = true;
                        }
                    }
                }
                if (completed) {
                    request.state = "done";
                } else {
                    // The prompt has closed: the same thing may be done once within the hour
                    requests.grants.add (new Grant () {
                        uid = request.uid, link = link.id, expires = now () + Grant.LIFETIME,
                        key = Grant.key_for (request.action, request.message, request.detail)
                    });
                }
            } else if (request.kind == "time") {
                var parts = request.detail.split ("|");
                try {
                    // "The rest of the day" answered the day after is not an answer about that day
                    if (parts.length != 2 || parts[1] != new DateTime.now_local ().format ("%F")) {
                        throw new LinkError.INVALID ("The request was for another day");
                    }
                    yield time_keeper.grant ((uint) request.uid, int.parse (parts[0]));
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not give more time: %s", e.message);
                    request.state = "failed";
                }
                commit ();
            } else if (request.kind == "app") {
                try {
                    yield app_blocks.unblock ((uid_t) request.uid, request.detail);
                    // Allowing Drift, Atelier, Cabinet or the agent launcher is allowing what they are
                    var feature = AiPolicy.feature_of (request.detail);
                    if (feature != "") {
                        ai_policy.allow ((uint) request.uid, feature);
                    }
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not allow %s: %s", request.detail, e.message);
                    request.state = "failed";
                }
                commit ();
            } else if (request.kind == "ai") {
                try {
                    ai_policy.allow ((uint) request.uid, request.detail);
                    yield app_blocks.sync_ai ((uid_t) request.uid, ai_policy.read ((uint) request.uid) ?? new string[0],
                                              true);
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not allow %s: %s", request.detail, e.message);
                    request.state = "failed";
                }
                commit ();
            } else if (request.kind == "website") {
                try {
                    yield web_filters.allow ((uid_t) request.uid, request.detail);
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not allow %s: %s", request.detail, e.message);
                    request.state = "failed";
                }
            } else if (request.kind == "install" && request.action == "android") {
                try {
                    yield app_blocks.approve_android ((uid_t) request.uid,
                                                      request.detail.substring (AndroidApps.PREFIX.length));
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not allow %s: %s", request.detail, e.message);
                    request.state = "failed";
                }
            } else if (request.kind == "install") {
                commit ();
                try {
                    var allowed = false;
                    try {
                        yield install (request);
                    } catch (GLib.Error e) {
                        // Flatpak holds back what has not been approved for this computer, and keeps what it asked
                        // for. Approve exactly what the parent was shown, then install again.
                        if (Access.digest (request.access) == "") {
                            throw e;
                        }
                        yield approve_access (request);
                        yield install (request);
                        allowed = true;
                    }
                    // An app already there deploys nothing, so nothing was held back: this account still needs the yes
                    if (!allowed && Access.digest (request.access) != "") {
                        yield approve_access (request);
                    }
                    request.state = "done";
                } catch (GLib.Error e) {
                    warning ("Could not install %s: %s", request.detail, e.message);
                    request.state = "failed";
                }
            }
            commit ();
        }

        /* Also an update that was held back */
        private async void install (Request request) throws GLib.Error {
            // Getting from an OCI remote takes a session bus, which a system service has none of
            var process = new Subprocess.newv (
                { "dbus-run-session", "--", "flatpak", "install", "--system", "-y", "--noninteractive", "--or-update",
                  request.action, request.detail },
                SubprocessFlags.STDOUT_SILENCE);
            yield process.wait_check_async ();
        }

        /* Refused by the host if the app no longer asks for what the digest stands for */
        private async void approve_access (Request request) throws GLib.Error {
            var bus = yield Bus.get (BusType.SYSTEM);
            yield bus.call ("com.oculusdesktop.AppServices", "/com/oculusdesktop/AppServices",
                            "com.oculusdesktop.AppServices", "ApproveFor",
                            new Variant ("(ssu)", request.detail.split ("/")[1], Access.digest (request.access),
                                         (uint) request.uid),
                            null, DBusCallFlags.NONE, -1);
        }

        /* ---- The parent's computer ---- */

        private void received (Link link, Request request) {
            if (request.id == "" || request.id.length > 64 || requests.find (request.id, true) != null) {
                return;
            }
            request.incoming = true;
            request.link = link.id;
            request.uid = link.owner_uid;
            request.state = "waiting";
            request.expires = int64.min (request.expires, now () + MESSAGE_LIFETIME);
            if (request.expires > now () && requests.add (request)) {
                commit ();
            }
        }

        public void answer (int uid, string id, bool approve) throws LinkError {
            var request = requests.find (id, true);
            var link = request != null ? store.find (request.link) : null;
            if (request == null || link == null || request.uid != uid || request.state != "waiting") {
                throw new LinkError.INVALID (_("That request is no longer waiting."));
            }
            request.state = approve ? "approved" : "declined";
            send_answer (link, request);
            commit ();
        }

        /* The caller's own requests: the ones to answer, and the ones made */
        public string list (int uid) {
            var builder = new Json.Builder ();
            builder.begin_array ();
            foreach (var request in requests.requests) {
                if (request.uid != uid) {
                    continue;
                }
                var link = store.find (request.link);
                builder.begin_object ();
                builder.set_member_name ("request");
                request.write (builder);
                builder.set_member_name ("device").add_string_value (link != null ? link.device_name : "");
                builder.end_object ();
            }
            builder.end_array ();
            return to_json (builder.get_root ());
        }
    }
}
