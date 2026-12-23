/* oculus-familyd: the links between a parent's computers and a child's. Runs as root on the system bus as
 * com.oculusdesktop.Family1; Screen Time & Limits is its client. */
namespace Family {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.Family1")]
    public class Daemon : Object {
        private const string STATE_DIR = "/var/lib/oculus-family";

        /* Something in GetState () changed */
        public signal void changed ();

        [DBus (visible = false)]
        public Store store { get; private set; }

        private Tailnet tailnet = new Tailnet ();
        private Client client = new Client ();
        private Server server;
        private Lockdown lockdown;
        private WebFilters web_filters;
        private Policies policies;
        private TimeKeeper time_keeper;
        private AppUsage app_usage;
        private ActivityLog activity;
        private AppBlocks app_blocks;
        private Mct.Manager filter_watch;
        /* An account tried to start an app it isn't allowed */
        public signal void app_blocked (uint32 uid, string key);
        [DBus (visible = false)]
        public Asking asking { get; private set; }
        /* What GetRequests () returns has changed */
        public signal void requests_changed ();
        /* What GetActivityState () returns may have changed */
        public signal void activity_state_changed ();
        private Polkit.Authority authority;
        private DBusConnection bus;
        private bool accepting = false;

        [DBus (visible = false)]
        public async void start (DBusConnection connection) throws GLib.Error {
            bus = connection;
            authority = yield Polkit.Authority.get_async ();
            DirUtils.create_with_parents (STATE_DIR, 0700);
            store = new Store (Path.build_filename (STATE_DIR, "links.json"));
            store.load ();
            server = new Server (this, tailnet);
            lockdown = new Lockdown (tailnet);
            web_filters = new WebFilters (connection);
            app_usage = new AppUsage (STATE_DIR);
            activity = new ActivityLog (STATE_DIR);
            time_keeper = new TimeKeeper (connection, STATE_DIR);
            time_keeper.used.connect ((uid, seconds, limited) => {
                // Accounts somebody supervises, not everybody's
                if (limited || asking.supervises ((int) uid)) {
                    app_usage.record (uid, seconds);
                    app_usage.save ();
                }
            });
            time_keeper.start ();
            app_blocks = new AppBlocks (connection);
            app_blocks.refused.connect ((uid, path) => app_blocked (uid, path));
            app_blocks.start (regular_users ());
            filter_watch = new Mct.Manager (connection);
            filter_watch.app_filter_changed.connect (() => app_blocks.apply.begin (regular_users ()));
            asking = new Asking (store, tailnet, client, connection, web_filters, time_keeper, app_blocks, STATE_DIR);
            asking.changed.connect (() => requests_changed ());
            yield lockdown.apply (store.managed (), supervised_users ());
            yield update_listener ();
            policies = new Policies (connection, time_keeper, activity);
            web_filters.refresh_addresses.begin (regular_users ());
            Timeout.add_seconds (30, () => {
                tick.begin ();
                return Source.CONTINUE;
            });
            asking.start.begin ();
            sync_ai.begin ();
        }

        private async void tick () {
            if (store.expire_invitations (now ())) {
                commit ();
            }
            if (store.managed ()) {
                yield lockdown.enforce ();
            }
            yield update_listener ();
            yield asking.tick ();
            activity.save ();
            yield sync_ai ();
            // Also after an update has replaced a blocked program's file
            yield app_blocks.apply (regular_users ());
        }

        /* Every supervised account has an AI lock (nothing allowed until a parent says so); an account nobody
         * supervises any more has none. */
        private async void sync_ai () {
            var policy = new AiPolicy ();
            var uids = regular_users ();
            // A homed account may not be listed by getpwent
            foreach (unowned var name in supervised_users ()) {
                unowned var entry = Posix.getpwnam (name);
                if (entry != null && !(entry.pw_uid in uids)) {
                    uids += entry.pw_uid;
                }
            }
            foreach (var uid in uids) {
                try {
                    if (asking.supervises ((int) uid)) {
                        var allowed = policy.read ((uint) uid);
                        if (allowed == null) {
                            allowed = new string[0];
                            policy.write ((uint) uid, allowed);
                        }
                        yield app_blocks.sync_ai (uid, allowed, false);
                    } else if (policy.read ((uint) uid) != null) {
                        policy.release ((uint) uid);
                        yield app_blocks.sync_ai (uid, AiPolicy.FEATURES, true);
                    }
                } catch (GLib.Error e) {
                    warning ("Could not apply the AI lock of %u: %s", (uint) uid, e.message);
                }
            }
        }

        private string[] supervised_users () {
            string[] users = {};
            foreach (var link in store.links) {
                if (link.parent) {
                    foreach (unowned var user in link.users) {
                        if (!(user in users)) {
                            users += user;
                        }
                    }
                }
            }
            return users;
        }

        private static int64 now () {
            return new DateTime.now_utc ().to_unix ();
        }

        private void commit () {
            try {
                store.save ();
            } catch (GLib.Error e) {
                critical ("Could not save the links: %s", e.message);
            }
            changed ();
        }

        private async void update_listener () {
            string[] addresses = {};
            if (store.links.size > 0 || store.invitations.size > 0 || asking.relaying) {
                try {
                    Peer self;
                    string state;
                    yield tailnet.status (out self, out addresses, out state);
                } catch (GLib.Error e) {
                    debug ("No Tailscale address: %s", e.message);
                }
            }
            server.listen (addresses);
        }

        /* ---- Who is asking ---- */

        private async int caller_uid (BusName sender) throws GLib.Error {
            var reply = yield bus.call ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixUser", new Variant ("(s)", sender), new VariantType ("(u)"),
                                        DBusCallFlags.NONE, -1);
            uint uid;
            reply.get ("(u)", out uid);
            return (int) uid;
        }

        private async void authorize (BusName sender, string action, string? message = null) throws GLib.Error {
            Polkit.Details? details = null;
            if (message != null) {
                // What is being agreed to, in the password prompt
                details = new Polkit.Details ();
                details.insert ("polkit.message", message);
            }
            var subject = new Polkit.SystemBusName (sender);
            var result = yield authority.check_authorization (
                subject, action, details, Polkit.CheckAuthorizationFlags.ALLOW_USER_INTERACTION);
            if (!result.get_is_authorized ()) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
        }

        private static string user_name (int uid) {
            unowned var entry = Posix.getpwuid ((Posix.uid_t) uid);
            return entry != null ? entry.pw_name : "";
        }

        /* The full name, for the account and labels on the other computer */
        private static string full_name (string user) {
            unowned var entry = Posix.getpwnam (user);
            if (entry == null) {
                return user;
            }
            // An account without a full name has an empty field, which splits into nothing
            var comma = entry.pw_gecos.index_of_char (',');
            var name = (comma < 0 ? entry.pw_gecos : entry.pw_gecos.substring (0, comma)).strip ();
            return name != "" ? name : user;
        }

        private static uid_t[] regular_users () {
            uid_t[] uids = {};
            unowned Posix.Passwd? entry;
            Posix.setpwent ();
            while ((entry = Posix.getpwent ()) != null) {
                if (entry.pw_uid >= 1000 && entry.pw_uid < 65534) {
                    uids += entry.pw_uid;
                }
            }
            Posix.endpwent ();
            return uids;
        }

        /* ---- Websites, for the caller's own account ---- */

        public async void get_website_status (string host, BusName sender, out bool blocked, out string reason) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var why = yield web_filters.reason ((uid_t) uid, host);
            blocked = why != "";
            reason = why;
        }

        /* An administrator's password unblocks the site for whoever asked */
        public async void allow_website (string host, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            if (SiteRules.normalize (host) == "") {
                throw new LinkError.INVALID (_("That is not a website address."));
            }
            yield authorize (sender, "com.oculusdesktop.family.allow-website",
                             _("Authentication is required to allow the website %s").printf (SiteRules.normalize (host)));
            yield web_filters.allow ((uid_t) uid, host);
        }

        /* ---- State ---- */

        /* This computer's links as JSON. A device linked from here is shown only to the user who linked it. */
        public async string get_state (BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("managed").add_boolean_value (store.managed ());
            builder.set_member_name ("relaying").add_boolean_value (asking.relaying);

            builder.set_member_name ("parents").begin_array ();
            foreach (var link in store.links) {
                if (link.parent) {
                    describe (builder, link);
                }
            }
            builder.end_array ();

            builder.set_member_name ("devices").begin_array ();
            // For the warning before a managed computer drops off the tailnet: it says so itself, to nobody
            var peers = new HashTable<string, Peer> (str_hash, str_equal);
            try {
                Peer self;
                string[] ips;
                string state;
                foreach (var peer in yield tailnet.status (out self, out ips, out state)) {
                    peers[peer.id] = peer;
                }
            } catch (GLib.Error e) {
                debug ("No Tailscale status: %s", e.message);
            }
            foreach (var link in store.links) {
                if (!link.parent && link.owner_uid == uid) {
                    describe (builder, link, peers[link.device_id]);
                }
            }
            builder.end_array ();

            builder.set_member_name ("invitations").begin_array ();
            foreach (var invitation in store.invitations) {
                builder.begin_object ();
                builder.set_member_name ("device-id").add_string_value (invitation.device_id);
                builder.set_member_name ("device-name").add_string_value (invitation.device_name);
                builder.set_member_name ("expires").add_int_value (invitation.expires);
                builder.set_member_name ("users").begin_array ();
                foreach (unowned var user in invitation.users) {
                    builder.add_string_value (user);
                }
                builder.end_array ();
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* Everything about a link except its keys */
        private void describe (Json.Builder builder, Link link, Peer? peer = null) {
            builder.begin_object ();
            if (peer != null) {
                builder.set_member_name ("key-expires").add_int_value (peer.key_expiry);
                builder.set_member_name ("key-expired").add_boolean_value (peer.key_expired);
            }
            builder.set_member_name ("id").add_string_value (link.id);
            builder.set_member_name ("device-id").add_string_value (link.device_id);
            builder.set_member_name ("device-name").add_string_value (link.device_name);
            builder.set_member_name ("person").add_string_value (link.person);
            builder.set_member_name ("tailnet-user").add_string_value (link.tailnet_user);
            builder.set_member_name ("account").add_string_value (link.account);
            builder.set_member_name ("last-seen").add_int_value (link.last_seen);
            builder.set_member_name ("users").begin_array ();
            foreach (unowned var user in link.users) {
                builder.add_string_value (user);
            }
            builder.end_array ();
            builder.end_object ();
        }

        /* The other devices on the tailnet, to choose from */
        public async string get_peers () throws GLib.Error {
            Peer self;
            string[] ips;
            string state;
            var peers = yield tailnet.status (out self, out ips, out state);
            if (ips.length == 0) {
                throw new LinkError.FAILED (_("Turn on Tailscale and sign in first."));
            }
            var builder = new Json.Builder ();
            builder.begin_array ();
            foreach (var peer in peers) {
                builder.begin_object ();
                builder.set_member_name ("id").add_string_value (peer.id);
                builder.set_member_name ("name").add_string_value (peer.name);
                builder.set_member_name ("os").add_string_value (peer.os);
                builder.set_member_name ("user").add_string_value (peer.user);
                builder.set_member_name ("online").add_boolean_value (peer.online);
                builder.end_object ();
            }
            builder.end_array ();
            return to_json (builder.get_root ());
        }

        private async Peer find_peer (string id) throws GLib.Error {
            Peer self;
            string[] ips;
            string state;
            foreach (var peer in yield tailnet.status (out self, out ips, out state)) {
                if (peer.id == id) {
                    return peer;
                }
            }
            throw new LinkError.INVALID (_("That device is not on your tailnet."));
        }

        /* ---- The child's computer ---- */

        /* Lets the device `device_id` link as a parent of `users` within a day. */
        public async void invite_parent (string device_id, string[] users, BusName sender) throws GLib.Error {
            // The caller's array is gone after the first wait; keep a copy
            string[] supervised = users;
            yield authorize (sender, "com.oculusdesktop.family.invite");
            if (supervised.length == 0) {
                throw new LinkError.INVALID (_("Choose who the parent supervises."));
            }
            foreach (unowned var user in supervised) {
                unowned var entry = Posix.getpwnam (user);
                if (entry == null || entry.pw_uid < 1000 || user.has_prefix ("-")) {
                    throw new LinkError.INVALID (_("No such user: %s"), user);
                }
            }
            var peer = yield find_peer (device_id);
            cancel (device_id);
            var invitation = new Invitation () {
                device_id = peer.id,
                device_name = peer.name,
                tailnet_user = peer.user,
                expires = now () + Store.INVITATION_LIFETIME
            };
            invitation.users = supervised;
            store.invitations.add (invitation);
            commit ();
            yield update_listener ();
        }

        private void cancel (string device_id) {
            for (var i = store.invitations.size - 1; i >= 0; i--) {
                if (store.invitations[i].device_id == device_id) {
                    store.invitations.remove_at (i);
                }
            }
        }

        public async void cancel_invitation (string device_id, BusName sender) throws GLib.Error {
            yield authorize (sender, "com.oculusdesktop.family.cancel");
            cancel (device_id);
            commit ();
            yield update_listener ();
        }

        /* The invited device takes up its invitation: make its remote administrator account and exchange keys. */
        [DBus (visible = false)]
        public async string accept_link (Peer peer, Json.Object request) throws GLib.Error {
            var invitation = store.invitation_for (peer.id, now ());
            if (invitation == null || invitation.tailnet_user != peer.user || accepting) {
                throw new LinkError.REFUSED ("This computer is not expecting that device. Invite it again there.");
            }
            var person = str (request, "person");
            var sign_key = str (request, "sign-key");
            var box_key = str (request, "box-key");
            if (person == "" || person.length > 100 || Base64.decode (sign_key).length != Sodium.SIGN_PUBLIC_BYTES
                || Base64.decode (box_key).length != Sodium.BOX_PUBLIC_BYTES) {
                throw new LinkError.INVALID ("Bad request");
            }

            accepting = true;
            Link? link = null;
            try {
                // The same parent adding this computer again keeps the account and whoever was already supervised
                Link? previous = null;
                foreach (var old in store.links) {
                    if (old.parent && old.device_id == peer.id && old.person == person) {
                        previous = old;
                    }
                }
                var password_hash = str (request, "password-hash");
                var ssh_key = str (request, "ssh-key");
                string account;
                if (previous != null) {
                    account = previous.account;
                    yield RemoteAdmin.set_credentials (account, password_hash, ssh_key);
                } else {
                    account = yield RemoteAdmin.create (person, password_hash, ssh_key);
                }

                var signing = KeyPair.signing ();
                var sealing = KeyPair.sealing ();
                link = new Link () {
                    id = random_id (),
                    parent = true,
                    device_id = peer.id,
                    device_name = peer.name,
                    tailnet_user = peer.user,
                    person = person,
                    account = account,
                    my_sign_public = signing.public_key,
                    my_sign_secret = signing.secret_key,
                    my_box_public = sealing.public_key,
                    my_box_secret = sealing.secret_key,
                    peer_sign_key = sign_key,
                    peer_box_key = box_key,
                    created = now (),
                    last_seen = now ()
                };
                string[] users = invitation.users;
                if (previous != null) {
                    foreach (unowned var user in previous.users) {
                        if (!(user in users)) {
                            users += user;
                        }
                    }
                    store.links.remove (previous);
                }
                link.users = users;
                cancel (peer.id);
                store.links.add (link);
                commit ();
                yield lockdown.apply (true, supervised_users ());
                yield asking.watch ();
                // Only once there is another administrator
                foreach (unowned var user in link.users) {
                    try {
                        yield RemoteAdmin.make_standard (user);
                        yield allow_user_installs (user, false);
                    } catch (GLib.Error e) {
                        warning ("Could not make %s a standard user: %s", user, e.message);
                    }
                }
            } finally {
                accepting = false;
            }

            activity_state_changed ();

            Peer self;
            string[] ips;
            string state;
            yield tailnet.status (out self, out ips, out state);
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("link").add_string_value (link.id);
            builder.set_member_name ("account").add_string_value (link.account);
            builder.set_member_name ("device-name").add_string_value (self.name);
            builder.set_member_name ("sign-key").add_string_value (link.my_sign_public);
            builder.set_member_name ("box-key").add_string_value (link.my_box_public);
            builder.set_member_name ("users").begin_array ();
            foreach (unowned var user in link.users) {
                builder.add_string_value (user);
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        [DBus (visible = false)]
        public async string remote_status (Link link) throws GLib.Error {
            link.last_seen = now ();
            commit ();
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("account").add_string_value (link.account);
            builder.set_member_name ("users").begin_array ();
            foreach (unowned var user in link.users) {
                builder.begin_object ();
                builder.set_member_name ("name").add_string_value (user);
                builder.set_member_name ("full-name").add_string_value (full_name (user));
                builder.end_object ();
            }
            builder.end_array ();
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* A supervised account named by a parent's request */
        private unowned Posix.Passwd supervised (Link link, string user) throws LinkError {
            unowned var entry = user in link.users ? Posix.getpwnam (user) : null;
            if (entry == null) {
                throw new LinkError.REFUSED ("That account is not supervised by you");
            }
            return entry;
        }

        /* Everything Screen Time & Limits shows for one supervised account */
        [DBus (visible = false)]
        public async string remote_policy (Link link, string user) throws GLib.Error {
            unowned var entry = supervised (link, user);
            var uid = entry.pw_uid;
            var home = entry.pw_dir;
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("full-name").add_string_value (full_name (user));
            // AccountsService's own copy of the picture, not a file the account could point elsewhere
            builder.set_member_name ("picture").add_string_value (
                Apps.image_data (Path.build_filename ("/var/lib/AccountsService/icons", user)));
            foreach (unowned var kind in Policies.KINDS) {
                var value = yield policies.read (uid, kind);
                builder.set_member_name (kind).add_string_value (value.print (true));
                builder.set_member_name (kind + "-revision").add_string_value (revision (value));
            }
            builder.set_member_name ("lists-updated").add_int_value (lists_updated (user));
            builder.set_member_name ("used-today").add_int_value ((int64) time_keeper.used_today ((uint) uid));
            builder.set_member_name ("applications");
            yield Apps.list (builder, user, home);
            builder.end_object ();
            link.last_seen = now ();
            commit ();
            return to_json (builder.get_root ());
        }

        [DBus (visible = false)]
        public async string remote_set_policy (Link link, Json.Object args) throws GLib.Error {
            var uid = supervised (link, str (args, "user")).pw_uid;
            var kind = str (args, "kind");
            var value = yield policies.write (uid, kind, str (args, "value"), str (args, "base"));
            if (kind == "activity") {
                activity_state_changed ();
            }
            if (kind == "web") {
                // Downloading lists can take minutes: the parent isn't kept waiting for it
                web_filters.update.begin (uid, (obj, res) => {
                    try {
                        web_filters.update.end (res);
                    } catch (GLib.Error e) {
                        warning ("Could not update the block lists: %s", e.message);
                    }
                });
            }
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("value").add_string_value (value.print (true));
            builder.set_member_name ("revision").add_string_value (revision (value));
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* When the account's filter was last compiled, or 0 */
        private static int64 lists_updated (string user) {
            Posix.Stat info;
            var path = Path.build_filename ("/var/lib/malcontent-nss/filter-lists", user);
            return Posix.stat (path, out info) == 0 ? (int64) info.st_mtime : 0;
        }

        /* Ends a parent's link: its account goes, and with the last one the lock on Tailscale. */
        [DBus (visible = false)]
        public async void drop_parent (Link link) throws GLib.Error {
            // One account may be shared by several parents' computers: it goes with the last of them
            var shared = false;
            foreach (var other in store.links) {
                if (other != link && other.parent && other.account == link.account) {
                    shared = true;
                }
            }
            if (!shared) {
                yield RemoteAdmin.remove (link.account);
            }
            store.links.remove (link);
            commit ();
            asking.forget_link (link.id);
            foreach (unowned var user in link.users) {
                if (!(user in supervised_users ())) {
                    yield allow_user_installs (user, true);
                    // What was kept was kept for that parent
                    unowned var entry = Posix.getpwnam (user);
                    if (entry != null) {
                        activity.forget ((uint) entry.pw_uid);
                    }
                }
            }
            activity_state_changed ();
            yield lockdown.apply (store.managed (), supervised_users ());
            // The request to unlink may have come in over the listener: let its answer out before closing it
            Timeout.add_seconds (2, () => {
                update_listener.begin ();
                return Source.REMOVE;
            });
        }

        /* On the child's computer: only the parent's own password allows it (see Lockdown's rules). */
        public async void remove_parent (string link_id, BusName sender) throws GLib.Error {
            var link = store.find (link_id);
            if (link == null || !link.parent) {
                throw new LinkError.INVALID ("No such parent");
            }
            yield authorize (sender, "com.oculusdesktop.family.unlink");
            yield drop_parent (link);
        }

        /* ---- One account on supervised computers, for a person's paired computers ---- */

        /* The paired computer asks (through oculus-pairingd): answers a parent computer working out which supervised
         * computers both are linked to. Only that service, as root, may call. */
        public async string handle (string account, string peer_name, string payload, BusName sender) throws GLib.Error {
            if ((yield caller_uid (sender)) != 0) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            unowned var entry = Posix.getpwnam (account);
            if (entry == null) {
                throw new LinkError.INVALID ("No such account");
            }
            return new MergeExchange (store).answer ((int) entry.pw_uid, parse_object (payload), now ());
        }

        /* The person at this computer: their paired computer is to share the parent account on every supervised
         * computer they are both linked to. Needs the person to be a parent here, and sends one message to each. */
        public async int share_parent_account (string pair_id, BusName sender) throws GLib.Error {
            yield authorize (sender, "com.oculusdesktop.family.add-device");
            var uid = yield caller_uid (sender);
            var account = user_name (uid);
            var caller = new PairingCaller (bus, account, pair_id);
            return yield new MergeExchange (store).start (uid, pair_id, caller, asking, now ());
        }

        /* ---- The parent's computer ---- */

        /* Takes up the invitation that `device_id` made for this computer. `password` is for the account created
         * there; only its hash is sent. `ssh_key` is the caller's public key, or "". */
        public async void add_device (string device_id, string password, string ssh_key, BusName sender) throws GLib.Error {
            yield authorize (sender, "com.oculusdesktop.family.add-device");
            var uid = yield caller_uid (sender);
            if (password.char_count () < 8) {
                throw new LinkError.INVALID (_("Use a password of at least 8 characters."));
            }
            if (!RemoteAdmin.valid_ssh_key (ssh_key)) {
                throw new LinkError.INVALID ("Not an SSH public key");
            }
            var peer = yield find_peer (device_id);
            unowned var salt = Crypt.gensalt (null, 0, null, 0);
            unowned var hash = salt != null ? Crypt.crypt (password, salt) : null;
            if (hash == null || !RemoteAdmin.valid_password_hash (hash)) {
                throw new LinkError.FAILED ("Could not hash the password");
            }

            var signing = KeyPair.signing ();
            var sealing = KeyPair.sealing ();
            var person = full_name (user_name (uid));
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("person").add_string_value (person);
            builder.set_member_name ("password-hash").add_string_value (hash);
            builder.set_member_name ("ssh-key").add_string_value (ssh_key);
            builder.set_member_name ("sign-key").add_string_value (signing.public_key);
            builder.set_member_name ("box-key").add_string_value (sealing.public_key);
            builder.end_object ();
            var reply = yield client.post (peer.ip, "link", to_json (builder.get_root ()), null);

            var link = new Link () {
                id = str (reply, "link"),
                device_id = peer.id,
                device_name = str (reply, "device-name"),
                tailnet_user = peer.user,
                person = person,
                account = str (reply, "account"),
                owner_uid = uid,
                my_sign_public = signing.public_key,
                my_sign_secret = signing.secret_key,
                my_box_public = sealing.public_key,
                my_box_secret = sealing.secret_key,
                peer_sign_key = str (reply, "sign-key"),
                peer_box_key = str (reply, "box-key"),
                created = now (),
                last_seen = now ()
            };
            link.users = strings (reply, "users");
            if (link.id == "" || store.find (link.id) != null) {
                throw new LinkError.FAILED ("That computer sent a bad reply");
            }
            // Linking again replaces what was there
            for (var i = store.links.size - 1; i >= 0; i--) {
                var old = store.links[i];
                if (!old.parent && old.device_id == peer.id && old.owner_uid == uid) {
                    store.links.remove_at (i);
                }
            }
            store.links.add (link);
            commit ();
        }

        private async Link own_device (string link_id, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var link = store.find (link_id);
            if (link == null || link.parent || link.owner_uid != uid) {
                throw new LinkError.INVALID ("No such device");
            }
            return link;
        }

        /* Asks a linked computer how it is; throws if it can't be reached. */
        public async string get_device_status (string link_id, BusName sender) throws GLib.Error {
            var link = yield own_device (link_id, sender);
            var peer = yield find_peer (link.device_id);
            var reply = yield client.call (link, peer.ip, "status");
            link.last_seen = now ();
            commit ();
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* The last answer about a linked computer's account, for when it can't be reached */
        private static string cache_path (string link_id, string user) throws LinkError {
            // Both names came from the other computer
            if (!Regex.match_simple ("^[0-9a-f]+$", link_id) || !Regex.match_simple ("^[a-z_][a-z0-9_.-]*$", user)) {
                throw new LinkError.INVALID ("Bad name");
            }
            return Path.build_filename (STATE_DIR, "policy-%s-%s.json".printf (link_id, user));
        }

        private static string with_state (Json.Object reply, bool offline, int64 fetched) {
            reply.set_boolean_member ("offline", offline);
            reply.set_int_member ("fetched", fetched);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* The settings of one account on a linked computer: asked for now, or as last seen if it can't be reached */
        public async string get_device_policy (string link_id, string user, BusName sender) throws GLib.Error {
            var link = yield own_device (link_id, sender);
            var path = cache_path (link.id, user);
            var args = new Json.Object ();
            args.set_string_member ("user", user);
            try {
                var peer = yield find_peer (link.device_id);
                var reply = yield client.call (link, peer.ip, "policy", args);
                var text = with_state (reply, false, now ());
                FileUtils.set_contents_full (path, text, -1, FileSetContentsFlags.CONSISTENT, 0600);
                link.last_seen = now ();
                store.save ();
                return text;
            } catch (GLib.Error e) {
                // A refusal is an answer; only silence falls back to what was seen before
                if (e is LinkError.REFUSED || !FileUtils.test (path, FileTest.EXISTS)) {
                    throw e;
                }
                string cached;
                FileUtils.get_contents (path, out cached);
                var reply = parse_object (cached);
                return with_state (reply, true, num (reply, "fetched"));
            }
        }

        public async string set_device_policy (string link_id, string user, string kind, string value, string base_revision,
                                               BusName sender) throws GLib.Error {
            var link = yield own_device (link_id, sender);
            yield authorize (sender, "com.oculusdesktop.family.manage-device");
            var args = new Json.Object ();
            args.set_string_member ("user", user);
            args.set_string_member ("kind", kind);
            args.set_string_member ("value", value);
            args.set_string_member ("base", base_revision);
            var peer = yield find_peer (link.device_id);
            var reply = yield client.call (link, peer.ip, "set-policy", args);
            // What is kept for when that computer is away has to include this change
            var path = cache_path (link.id, user);
            if (FileUtils.test (path, FileTest.EXISTS)) {
                string cached;
                FileUtils.get_contents (path, out cached);
                var seen = parse_object (cached);
                seen.set_string_member (kind, str (reply, "value"));
                seen.set_string_member (kind + "-revision", str (reply, "revision"));
                FileUtils.set_contents_full (path, with_state (seen, false, now ()), -1,
                                             FileSetContentsFlags.CONSISTENT, 0600);
            }
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* The applications of an account on this computer: the administrator's own list isn't the child's */
        public async string get_applications (string user, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            unowned var entry = Posix.getpwnam (user);
            if (entry == null || entry.pw_uid < 1000 || user.has_prefix ("-")) {
                throw new LinkError.INVALID (_("No such user: %s"), user);
            }
            var home = entry.pw_dir;
            if (uid != (int) entry.pw_uid && !is_administrator (uid)) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            var builder = new Json.Builder ();
            yield Apps.list (builder, user, home);
            return to_json (builder.get_root ());
        }

        private static bool is_administrator (int uid) {
            unowned var group = Posix.getgrnam ("wheel");
            var name = user_name (uid);
            return group != null && name in group.gr_mem;
        }

        /* Removes a linked computer. It is told to remove the account; `force` drops it here even if it can't be. */
        public async void remove_device (string link_id, bool force, BusName sender) throws GLib.Error {
            var link = yield own_device (link_id, sender);
            try {
                var peer = yield find_peer (link.device_id);
                yield client.call (link, peer.ip, "unlink");
            } catch (GLib.Error e) {
                if (!force) {
                    throw e;
                }
            }
            foreach (unowned var user in link.users) {
                try {
                    FileUtils.unlink (cache_path (link.id, user));
                } catch (LinkError e) {
                    debug ("%s", e.message);
                }
            }
            store.links.remove (link);
            commit ();
            asking.forget_link (link.id);
        }

        /* ---- Asking a parent ---- */

        /* Whether the caller has a parent to ask: installing is then asking */
        /* The caller's age rating limit as OARS values, empty without one: for Oculus Software to mark apps above it */
        public async HashTable<string, string> get_age_filter (BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var filter = yield new Mct.Manager (bus).get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
            var values = new HashTable<string, string> (str_hash, str_equal);
            foreach (unowned var section in filter.get_oars_sections ()) {
                var value = (int) filter.get_oars_value (section);
                values[section] = ((AppStream.ContentRatingValue) value).to_string ();
            }
            return values;
        }

        public async bool can_ask (BusName sender) throws GLib.Error {
            return asking.supervises (yield caller_uid (sender));
        }

        /* Apps in an account's own folder need no password, so a supervised account can't have them */
        private async void allow_user_installs (string user, bool allow) {
            unowned var entry = Posix.getpwnam (user);
            if (entry == null) {
                return;
            }
            try {
                yield bus.call ("org.freedesktop.Accounts", "/org/freedesktop/Accounts/User%u".printf ((uint) entry.pw_uid),
                                "org.freedesktop.DBus.Properties", "Set",
                                new Variant ("(ssv)", "com.endlessm.ParentalControls.AppFilter",
                                             "AllowUserInstallation", new Variant.boolean (allow)),
                                null, DBusCallFlags.NONE, -1);
            } catch (GLib.Error e) {
                warning ("Could not change whether %s may install apps: %s", user, e.message);
            }
        }

        /* For the password prompt agent: what it can offer for the prompt `cookie` shown to the caller */
        public async string prepare_prompt (string cookie, BusName sender) throws GLib.Error {
            return yield asking.prepare_prompt (yield caller_uid (sender), cookie);
        }

        public async void ask_permission (string cookie, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            yield asking.ask_permission (uid, full_name (user_name (uid)), cookie);
        }

        public async void ask_website (string host, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            yield asking.ask_website (uid, full_name (user_name (uid)), host);
        }

        /* The caller's latest request for a website: "none" without a linked parent, else "" or its state */
        public async string get_website_request (string host, BusName sender) throws GLib.Error {
            return asking.website_request (yield caller_uid (sender), host);
        }

        public async void ask_install (string app_ref, string remote, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            // The caller's strings stay, but look them over only once
            yield asking.ask_install (uid, full_name (user_name (uid)), app_ref, remote);
        }

        /* Asks a parent to allow installing an Android app */
        public async void ask_android_install (string package, string name, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            yield asking.ask_android_install (uid, full_name (user_name (uid)), package, name);
        }

        public async string get_requests (BusName sender) throws GLib.Error {
            return asking.list (yield caller_uid (sender));
        }

        /* Approving takes the parent's own password */
        public async void answer_request (string id, bool approve, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            if (approve) {
                yield authorize (sender, "com.oculusdesktop.family.answer");
            }
            asking.answer (uid, id, approve);
        }

        /* ---- Screen Time ---- */

        /* Screen time of another account is for itself, the login screen and administrators to see */
        private async void may_see (BusName sender, string user) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var name = user_name (uid);
            if (uid != 0 && name != user && name != "greetd" && !(name in members_of ("wheel"))) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
        }

        private static string[] members_of (string group) {
            unowned var entry = Posix.getgrnam (group);
            string[] members = {};
            if (entry != null) {
                foreach (unowned var member in entry.gr_mem) {
                    members += member;
                }
            }
            return members;
        }

        private static uint uid_of (string user) throws GLib.Error {
            unowned var entry = Posix.getpwnam (user);
            if (entry == null) {
                throw new LinkError.INVALID (_("There is no such account."));
            }
            return (uint) entry.pw_uid;
        }

        /* For pam_oculus_family: may this account be signed in to or unlocked now? */
        /* An account's weekend hours (see Week), for the settings on this computer */
        public async string get_week (string user, BusName sender) throws GLib.Error {
            yield may_see (sender, user);
            return time_keeper.week.get_plan ((uint) uid_of (user)).print (true);
        }

        public async void set_week (string user, string plan, BusName sender) throws GLib.Error {
            // The permission the settings page is unlocked with, which also allows changing the other limits
            yield authorize (sender, "com.oculusdesktop.settings.screentime-limits.administration");
            var uid = uid_of (user);
            if (uid < 1000) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            time_keeper.week.set_plan ((uint) uid, Variant.parse (new VariantType ("a{sv}"), plan));
            yield time_keeper.apply_week ((uint) uid, true);
        }

        public async void check_access (string user, BusName sender, out bool allowed, out string reason)
                throws GLib.Error {
            yield may_see (sender, user);
            var status = yield time_keeper.status (uid_of (user));
            allowed = status.allowed;
            reason = status.reason;
        }

        /* Today's screen time of an account, and whether more can be asked for */
        public async string get_time_status (string user, BusName sender) throws GLib.Error {
            yield may_see (sender, user);
            var uid = uid_of (user);
            var status = yield time_keeper.status (uid);
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("limited").add_boolean_value (status.limited);
            builder.set_member_name ("allowed").add_boolean_value (status.allowed);
            builder.set_member_name ("remaining").add_int_value ((int64) uint64.min (status.remaining, int64.MAX));
            builder.set_member_name ("used").add_int_value ((int64) status.used);
            builder.set_member_name ("reason").add_string_value (status.reason);
            builder.set_member_name ("can-ask").add_boolean_value (status.limited && asking.supervises ((int) uid));
            builder.set_member_name ("request").add_string_value (asking.time_request ((int) uid));
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* Asks a parent for `minutes` more today (0: the rest of the day). The login screen asks for the account
         * that could not sign in. */
        public async void ask_time (string user, int minutes, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var name = user_name (uid);
            if (name != user && name != "greetd") {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            yield asking.ask_time ((int) uid_of (user), full_name (user), minutes);
        }

        /* ---- What was used ---- */

        /* The window manager says which app is in front of its user. Only the system's own one is listened to. */
        public async void report_focus (string app_id, string name, BusName sender) throws GLib.Error {
            var reply = yield bus.call ("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
                                        "GetConnectionUnixProcessID", new Variant ("(s)", sender),
                                        new VariantType ("(u)"), DBusCallFlags.NONE, -1);
            uint pid;
            reply.get ("(u)", out pid);
            var program = "";
            try {
                program = FileUtils.read_link ("/proc/%u/exe".printf (pid));
            } catch (FileError e) {
                debug ("%s", e.message);
            }
            // Replaced by an update while running
            if (program != "/usr/bin/gala" && program != "/usr/bin/gala (deleted)") {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            app_usage.report ((uint) yield caller_uid (sender), app_id, name);
        }

        /* One day of the apps an account used (`date` "" is today): for itself and for administrators */
        public async string get_app_usage (string user, string date, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            if (uid != 0 && user_name (uid) != user && !is_administrator (uid)) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            return app_usage.to_json_day (uid_of (user), date);
        }

        /* The same for an account on a linked computer. Nothing is kept here: that computer has to be reachable. */
        public async string get_device_app_usage (string link_id, string user, string date, BusName sender)
                throws GLib.Error {
            var link = yield own_device (link_id, sender);
            var args = new Json.Object ();
            args.set_string_member ("user", user);
            args.set_string_member ("date", date);
            var peer = yield find_peer (link.device_id);
            var reply = yield client.call (link, peer.ip, "app-usage", args);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        [DBus (visible = false)]
        public string remote_app_usage (Link link, string user, string date) throws GLib.Error {
            return app_usage.to_json_day ((uint) supervised (link, user).pw_uid, date);
        }

        /* Whether the calling account is supervised, and whether its activity is to be recorded. For a supervised one
         * only a parent decides that, from their own computer (the "activity" policy). */
        public async void get_activity_state (BusName sender, out bool supervised, out bool record) throws GLib.Error {
            var uid = yield caller_uid (sender);
            supervised = user_name (uid) in supervised_users ();
            record = !supervised || activity.recording ((uint) uid);
        }

        /* The account's activity log passes on what was watched, visited and opened. Only supervised accounts are
         * kept. */
        public async void report_activity (HashTable<string, Variant> values, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            if (user_name (uid) in supervised_users ()) {
                activity.add ((uint) uid, values, now ());
            }
        }

        /* One day of an account's activity (`date` "" is today): for itself and for administrators */
        public async string get_activity (string user, string date, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            if (uid != 0 && user_name (uid) != user && !is_administrator (uid)) {
                throw new LinkError.REFUSED (_("Permission was not granted."));
            }
            return activity.to_json_day (uid_of (user), date);
        }

        /* The same for an account on a linked computer. Nothing is kept here: that computer has to be reachable. */
        public async string get_device_activity (string link_id, string user, string date, BusName sender)
                throws GLib.Error {
            var link = yield own_device (link_id, sender);
            var args = new Json.Object ();
            args.set_string_member ("user", user);
            args.set_string_member ("date", date);
            var peer = yield find_peer (link.device_id);
            var reply = yield client.call (link, peer.ip, "activity", args);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        [DBus (visible = false)]
        public string remote_activity (Link link, string user, string date) throws GLib.Error {
            return activity.to_json_day ((uint) supervised (link, user).pw_uid, date);
        }

        /* ---- View Screen ---- */

        /* The session agent of each account that has one, as the system bus names it */
        private HashTable<int, string> viewers = new HashTable<int, string> (direct_hash, direct_equal);

        public async void register_viewer (BusName sender) throws GLib.Error {
            viewers[yield caller_uid (sender)] = sender;
        }

        /* A parent asks to see the screen of a supervised account, from `address` */
        [DBus (visible = false)]
        public async string remote_view_screen (Link link, string user, string address) throws GLib.Error {
            var uid = (int) supervised (link, user).pw_uid;
            var reply = yield share_screen (uid, link.person, address, false);
            if (reply == null) {
                throw new LinkError.FAILED (_("%s isn’t signed in on that computer.").printf (full_name (user)));
            }
            return reply;
        }

        /* A parent asks for their own desktop, which nobody at the computer sees */
        [DBus (visible = false)]
        public async string remote_desktop (Link link, string address) throws GLib.Error {
            var uid = uid_of (link.account);
            var reply = yield share_screen ((int) uid, link.person, address, true);
            if (reply != null) {
                return reply;
            }
            yield systemd_unit ("StartUnit", desktop_unit (link.account));
            // Its agent reports in once the session is up
            for (var i = 0; i < 120 && reply == null; i++) {
                Timeout.add (500, remote_desktop.callback);
                yield;
                reply = yield share_screen ((int) uid, link.person, address, true);
            }
            if (reply == null) {
                yield systemd_unit ("StopUnit", desktop_unit (link.account));
                throw new LinkError.FAILED (_("The desktop could not be started."));
            }
            return reply;
        }

        private static string desktop_unit (string account) {
            return "oculus-remote-desktop@%s.service".printf (account);
        }

        private async void systemd_unit (string method, string unit) throws GLib.Error {
            yield bus.call ("org.freedesktop.systemd1", "/org/freedesktop/systemd1",
                            "org.freedesktop.systemd1.Manager", method, new Variant ("(ss)", unit, "replace"),
                            null, DBusCallFlags.NONE, -1);
        }

        /* Nobody is using a parent's desktop any more */
        public async void desktop_ended (BusName sender) throws GLib.Error {
            var account = user_name (yield caller_uid (sender));
            foreach (var link in store.links) {
                if (link.parent && link.account == account) {
                    yield systemd_unit ("StopUnit", desktop_unit (account));
                    return;
                }
            }
            throw new LinkError.REFUSED (_("Permission was not granted."));
        }

        /* Has the session of `uid` shared, with a password made for this once. What a viewer needs to connect, or
         * null if the account has no session here. */
        private async string? share_screen (int uid, string person, string address, bool control) throws GLib.Error {
            var agent = viewers[uid];
            if (agent == null) {
                return null;
            }
            var password = random_id ();
            string fingerprint;
            try {
                var reply = yield bus.call (agent, "/com/oculusdesktop/FamilyViewer",
                                            "com.oculusdesktop.FamilyViewer", "Start",
                                            new Variant ("(sssb)", person, address, password, control),
                                            new VariantType ("(s)"), DBusCallFlags.NONE, 25000);
                reply.get ("(s)", out fingerprint);
            } catch (GLib.Error e) {
                if (e is DBusError.SERVICE_UNKNOWN || e is DBusError.NAME_HAS_NO_OWNER) {
                    viewers.remove (uid);
                    return null;
                }
                message ("Could not share the screen of uid %d: %s", uid, e.message);
                throw new LinkError.FAILED (_("The screen could not be shared."));
            }

            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("port").add_int_value (control ? DESKTOP_PORT : ASSIST_PORT);
            builder.set_member_name ("username").add_string_value ("parent");
            builder.set_member_name ("password").add_string_value (password);
            builder.set_member_name ("fingerprint").add_string_value (fingerprint);
            builder.end_object ();
            return to_json (builder.get_root ());
        }

        /* The parent's side: what a viewer needs to connect, with the computer's address */
        public async string view_screen (string link_id, string user, BusName sender) throws GLib.Error {
            var args = new Json.Object ();
            args.set_string_member ("user", user);
            return yield ask_for_screen (link_id, "view-screen", args, sender);
        }

        public async string open_desktop (string link_id, BusName sender) throws GLib.Error {
            return yield ask_for_screen (link_id, "desktop", new Json.Object (), sender);
        }

        private async string ask_for_screen (string link_id, string method, Json.Object args, BusName sender)
                throws GLib.Error {
            var link = yield own_device (link_id, sender);
            var peer = yield find_peer (link.device_id);
            var reply = yield client.call (link, peer.ip, method, args);
            reply.set_string_member ("address", peer.ip);
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }

        /* ---- Blocked apps ---- */

        /* Asks a parent to allow one AI feature: ask, creative, agents, downloads or cloud. Also what the model service
         * calls when a download is refused. */
        public async void ask_ai (string feature, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            yield asking.ask_ai ((int) uid, full_name (user_name (uid)), feature);
        }

        /* "" or the state of the latest request for an AI feature */
        public async string get_ai_request (string feature, BusName sender) throws GLib.Error {
            return asking.ai_request ((int) (yield caller_uid (sender)), feature);
        }

        /* Asks a parent to allow the app that `key` (a path or Flatpak ref of the caller's blocked list) names */
        public async void ask_app (string key, BusName sender) throws GLib.Error {
            var uid = yield caller_uid (sender);
            var user = user_name (uid);
            unowned var entry = Posix.getpwnam (user);
            if (entry == null || !(key in yield app_blocks.blocked ((uid_t) uid))) {
                throw new LinkError.INVALID (_("There is nothing to ask for."));
            }
            var home = entry.pw_dir;
            // Named from this computer's own list, not by the account asking
            var builder = new Json.Builder ();
            yield Apps.list (builder, user, home);
            var name = key;
            foreach (var element in builder.get_root ().get_array ().get_elements ()) {
                var app = element.get_object ();
                if (app.get_string_member ("ref") == key || app.get_string_member ("path") == key) {
                    // The program's own entry over others that start the same program for something else
                    var own = app.get_string_member ("id") == Path.get_basename (key) + ".desktop";
                    if (name == key || own) {
                        name = app.get_string_member ("name");
                    }
                }
            }
            yield asking.ask_app (uid, full_name (user), key, name);
        }

        /* Whether this computer holds requests and answers for devices that are away */
        public async void set_relaying (bool enabled, BusName sender) throws GLib.Error {
            yield authorize (sender, "com.oculusdesktop.family.relay");
            asking.change_relaying (enabled);
            changed ();
            yield update_listener ();
        }
    }

    /* The object is there before the name, so that a call that activated the service finds it. */
    private static async void serve (MainLoop loop) throws GLib.Error {
        var connection = yield Bus.get (BusType.SYSTEM);
        var daemon = new Daemon ();
        yield daemon.start (connection);
        connection.register_object ("/com/oculusdesktop/Family1", daemon);
        Bus.own_name_on_connection (connection, "com.oculusdesktop.Family1", BusNameOwnerFlags.NONE, null, () => {
            critical ("Could not own the bus name");
            loop.quit ();
        });
        serving = daemon;
    }

    private static Daemon? serving = null;

    public static int main (string[] args) {
        Intl.setlocale (LocaleCategory.ALL, "");
        Intl.bindtextdomain (GETTEXT_PACKAGE, LOCALEDIR);
        Intl.textdomain (GETTEXT_PACKAGE);
        if (Sodium.init () < 0) {
            critical ("libsodium did not start");
            return 1;
        }

        var loop = new MainLoop ();
        var status = 0;
        serve.begin (loop, (obj, res) => {
            try {
                serve.end (res);
            } catch (GLib.Error e) {
                critical ("Could not start: %s", e.message);
                status = 1;
                loop.quit ();
            }
        });
        loop.run ();
        return status;
    }

    /* A call to the paired computer through oculus-pairingd, which signs it with the pairing's key */
    public class PairingCaller : Object, PeerCaller {
        private DBusConnection bus;
        private string account;
        private string pair_id;

        public PairingCaller (DBusConnection bus, string account, string pair_id) {
            this.bus = bus;
            this.account = account;
            this.pair_id = pair_id;
        }

        public async Json.Object call (Json.Object request) throws GLib.Error {
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (request);
            var reply = yield bus.call ("com.oculusdesktop.PairingD1", "/com/oculusdesktop/PairingD1",
                                        "com.oculusdesktop.PairingD1", "CallPeerFor",
                                        new Variant ("(ssss)", account, pair_id, "oculus-family", to_json (node)),
                                        new VariantType ("(s)"), DBusCallFlags.NONE, 60000);
            string text;
            reply.get ("(s)", out text);
            return parse_object (text);
        }
    }
}
