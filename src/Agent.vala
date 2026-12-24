/* oculus-family-agent: the family service as the user's session sees it. It announces requests (a child's to a
 * parent, the answers back to the child), shows the window where a parent answers, and passes on what sandboxed apps
 * (the browser's blocked page) may ask: they get to talk to this name only, not to the system service. */
namespace Family {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.Family1")]
    private interface System : Object {
        public signal void requests_changed ();
        public signal void app_blocked (uint32 uid, string key);
        public abstract async bool can_ask () throws GLib.Error;
        public abstract async void ask_app (string key) throws GLib.Error;
        public abstract async void get_website_status (string host, out bool blocked, out string reason) throws GLib.Error;
        public abstract async void allow_website (string host) throws GLib.Error;
        public abstract async void ask_website (string host) throws GLib.Error;
        public abstract async string get_website_request (string host) throws GLib.Error;
        public abstract async string get_requests () throws GLib.Error;
        public abstract async void answer_request (string id, bool approve) throws GLib.Error;
        public abstract async string get_time_status (string user) throws GLib.Error;
        public abstract async void ask_time (string user, int minutes) throws GLib.Error;
        public abstract async void register_viewer () throws GLib.Error;
        public abstract async string get_state () throws GLib.Error;
        public abstract async void desktop_ended () throws GLib.Error;
    }

    [DBus (name = "com.oculusdesktop.FamilyAgent")]
    public class Service : Object {
        private Agent agent;

        public Service (Agent agent) {
            this.agent = agent;
        }

        /* Whether and why the account's filter blocks `host`, and what can be asked: "none" without a linked
         * parent, else "" or the state of the request ("waiting", "done", "declined", "failed") */
        public async void blocked_site (string host, out bool blocked, out string reason, out string request)
            throws GLib.Error {
            var system = yield agent.system ();
            yield system.get_website_status (host, out blocked, out reason);
            request = yield system.get_website_request (host);
        }

        public async void allow_website (string host) throws GLib.Error {
            yield (yield agent.system ()).allow_website (host);
        }

        public async void ask_website (string host) throws GLib.Error {
            yield (yield agent.system ()).ask_website (host);
        }
    }

    public class Agent : Gtk.Application {
        private System? proxy = null;
        private uint registration = 0;
        /* What has been announced, by request: kept, so that signing in again doesn't repeat it */
        private HashTable<string, string> announced = new HashTable<string, string> (str_hash, str_equal);
        private HashTable<string, Json.Object> requests = new HashTable<string, Json.Object> (str_hash, str_equal);
        private HashTable<string, Gtk.Window> windows = new HashTable<string, Gtk.Window> (str_hash, str_equal);
        private string announced_path;
        private bool first_look = true;
        private Gtk.Window? time_window = null;
        /* Seconds left at the last look, to warn once as each mark is passed */
        private int64 last_remaining = int64.MAX;

        private Viewer viewer;

        public Agent () {
            Object (application_id: "com.oculusdesktop.FamilyAgent", flags: ApplicationFlags.IS_SERVICE);
        }

        public override bool dbus_register (DBusConnection connection, string object_path) throws GLib.Error {
            base.dbus_register (connection, object_path);
            registration = connection.register_object (object_path, new Service (this));
            return true;
        }

        public override void dbus_unregister (DBusConnection connection, string object_path) {
            if (registration != 0) {
                connection.unregister_object (registration);
                registration = 0;
            }
            base.dbus_unregister (connection, object_path);
        }

        public override void startup () {
            base.startup ();
            Granite.init ();

            var review = new SimpleAction ("review", VariantType.STRING);
            review.activate.connect ((parameter) => show_request (parameter.get_string ()));
            add_action (review);
            var more_time = new SimpleAction ("more-time", null);
            more_time.activate.connect (() => more_time_dialog ());
            add_action (more_time);
            // Flatpak calls this for an app it refuses to run
            var blocked = new SimpleAction ("blocked-app", VariantType.STRING);
            blocked.activate.connect ((parameter) => app_refused.begin (parameter.get_string ()));
            add_action (blocked);
            var ask_app = new SimpleAction ("ask-app", VariantType.STRING);
            ask_app.activate.connect ((parameter) => ask_for_app.begin (parameter.get_string ()));
            add_action (ask_app);

            var directory = Path.build_filename (Environment.get_user_state_dir (), "oculus-family");
            DirUtils.create_with_parents (directory, 0700);
            announced_path = Path.build_filename (directory, "announced");
            load_announced ();

            viewer = new Viewer (this);
            viewer.abandoned.connect (() => end_desktop.begin ());
            offer_viewing.begin ();

            hold ();
            watch.begin ();
            // Days in advance is soon enough, so once an hour
            Timeout.add_seconds (60, () => {
                check_keys.begin ();
                return Source.REMOVE;
            });
            Timeout.add_seconds (3600, () => {
                check_keys.begin ();
                return Source.CONTINUE;
            });
            // Not at once: at sign-in the notification server may not be up yet
            Timeout.add_seconds (30, () => {
                check_time.begin ();
                return Source.CONTINUE;
            });
        }

        public override void activate () {
        }

        public override void shutdown () {
            viewer.stop_all ();
            base.shutdown ();
        }

        /* Puts "View Screen" within the system service's reach, again each time that service starts */
        private async void offer_viewing () {
            try {
                var bus = yield Bus.get (BusType.SYSTEM);
                bus.register_object ("/com/oculusdesktop/FamilyViewer", viewer);
                Bus.watch_name_on_connection (bus, "com.oculusdesktop.Family1", BusNameWatcherFlags.NONE, () => {
                    register_viewer.begin ();
                });
            } catch (GLib.Error e) {
                debug ("No screen viewing: %s", e.message);
            }
        }

        private async void end_desktop () {
            try {
                yield (yield system ()).desktop_ended ();
            } catch (GLib.Error e) {
                warning ("Could not end this session: %s", e.message);
            }
        }

        private async void register_viewer () {
            try {
                yield (yield system ()).register_viewer ();
            } catch (GLib.Error e) {
                debug ("No screen viewing: %s", e.message);
            }
        }

        internal async System system () throws GLib.Error {
            if (proxy == null) {
                var next = yield Bus.get_proxy<System> (BusType.SYSTEM, "com.oculusdesktop.Family1",
                                                        "/com/oculusdesktop/Family1");
                // An administrator may take a while to type a password, and the lists to download
                ((DBusProxy) next).g_default_timeout = int.MAX;
                // Only the first: its signals are listened to, and another caller may have got here meanwhile
                if (proxy == null) {
                    proxy = next;
                }
            }
            return proxy;
        }

        private async void watch () {
            try {
                var family = yield system ();
                family.requests_changed.connect (() => refresh.begin ());
                family.app_blocked.connect ((uid, key) => {
                    if (uid == (uint32) Posix.getuid ()) {
                        app_refused.begin (key);
                    }
                });
                yield refresh ();
            } catch (GLib.Error e) {
                debug ("No family service: %s", e.message);
            }
        }

        private async Json.Object time_status () throws GLib.Error {
            var parser = new Json.Parser ();
            parser.load_from_data (yield (yield system ()).get_time_status (Environment.get_user_name ()));
            return parser.get_root ().get_object ();
        }

        /* Says when the screen time is about to run out */
        private async void check_time () {
            try {
                var status = yield time_status ();
                if (!status.get_boolean_member ("limited") || !status.get_boolean_member ("allowed")) {
                    last_remaining = int64.MAX;
                    withdraw_notification ("screen-time");
                    return;
                }
                var remaining = status.get_int_member ("remaining");
                foreach (var minutes in new int[] { 1, 5, 15 }) {
                    if (remaining <= minutes * 60) {
                        if (last_remaining > minutes * 60) {
                            warn (minutes, status.get_boolean_member ("can-ask"));
                        }
                        break;
                    }
                }
                last_remaining = remaining;
            } catch (GLib.Error e) {
                debug ("Could not read the screen time: %s", e.message);
            }
        }

        private void warn (int minutes, bool can_ask) {
            var notification = new Notification (
                ngettext ("%d minute of screen time left", "%d minutes of screen time left", minutes).printf (minutes)
            );
            notification.set_body (_("Save your work. The screen locks when the time is up."));
            notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
            notification.set_priority (NotificationPriority.HIGH);
            if (can_ask) {
                notification.add_button (_("Ask for More Time"), "app.more-time");
                notification.set_default_action ("app.more-time");
            }
            send_notification ("screen-time", notification);
        }

        /* A computer managed from here can't be reached once its Tailscale sign-in runs out: said two weeks ahead,
         * again three days ahead, and when it has happened */
        private async void check_keys () {
            try {
                var parser = new Json.Parser ();
                parser.load_from_data (yield (yield system ()).get_state ());
                var now = new DateTime.now_utc ().to_unix ();
                foreach (var element in parser.get_root ().get_object ().get_array_member ("devices").get_elements ()) {
                    var device = element.get_object ();
                    if (!device.has_member ("key-expires")) {
                        continue;
                    }
                    var expires = device.get_int_member ("key-expires");
                    var expired = device.get_boolean_member ("key-expired");
                    var id = "key:" + str (device, "id");
                    var left = expires - now;
                    var level = expired || (expires > 0 && left <= 0) ? 3
                                : expires <= 0 ? 0 : left <= 3 * 86400 ? 2 : left <= 14 * 86400 ? 1 : 0;
                    if (level == 0) {
                        announced.remove (id);
                        withdraw_notification (id);
                        continue;
                    }
                    var mark = "%d:%lld".printf (level, expires);
                    if (announced[id] == mark) {
                        continue;
                    }
                    announced[id] = mark;

                    var name = str (device, "device-name");
                    var notification = new Notification (
                        level == 3 ? _("%s has dropped off Tailscale").printf (name)
                                   : _("%s is about to drop off Tailscale").printf (name)
                    );
                    notification.set_body (level == 3
                        ? _("Its sign-in has expired. Sign in to Tailscale again on that computer.")
                        : _("Its sign-in expires on %s. Turn off key expiry for it in your Tailscale or Headscale admin settings, or sign in again on that computer.")
                            .printf (new DateTime.from_unix_local (expires).format ("%x")));
                    notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
                    notification.set_priority (NotificationPriority.HIGH);
                    send_notification (id, notification);
                }
                save_announced ();
            } catch (GLib.Error e) {
                debug ("Could not check the linked computers: %s", e.message);
            }
        }

        private void more_time_dialog () {
            if (time_window != null) {
                time_window.present ();
                return;
            }
            var dialog = new Granite.MessageDialog (
                _("Ask for more time"), _("A parent decides. You are told when they answer."),
                new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"), Gtk.ButtonsType.CANCEL
            );
            var choices = new Gtk.DropDown.from_strings ({
                duration (15), duration (30), duration (60), duration (0)
            }) {
                selected = 1
            };
            dialog.custom_bin.append (choices);
            var error_label = new Gtk.Label (null) { wrap = true, xalign = 0, visible = false, max_width_chars = 50 };
            error_label.add_css_class (Granite.CssClass.ERROR);
            dialog.custom_bin.append (error_label);

            var ask = dialog.add_button (_("Ask a Parent"), Gtk.ResponseType.ACCEPT);
            ask.add_css_class (Granite.CssClass.SUGGESTED);
            dialog.response.connect ((response) => {
                if (response != Gtk.ResponseType.ACCEPT) {
                    time_window = null;
                    dialog.destroy ();
                    return;
                }
                int[] minutes = { 15, 30, 60, 0 };
                ask_time.begin (minutes[choices.selected], dialog, error_label);
            });
            time_window = dialog;
            add_window (dialog);
            dialog.present ();
        }

        private async void ask_time (int minutes, Gtk.Window dialog, Gtk.Label error_label) {
            dialog.sensitive = false;
            try {
                yield (yield system ()).ask_time (Environment.get_user_name (), minutes);
                time_window = null;
                dialog.destroy ();
            } catch (GLib.Error e) {
                DBusError.strip_remote_error (e);
                error_label.label = e.message;
                error_label.visible = true;
                dialog.sensitive = true;
            }
        }

        private static string duration (int minutes) {
            return minutes == 0 ? _("The rest of the day")
                                : ngettext ("%d more minute", "%d more minutes", minutes).printf (minutes);
        }

        /* The app's name, for a path or a Flatpak ref */
        private static string app_name (string key) {
            // Not in one expression with a condition: Vala would free the parts before the name is used
            var id = "";
            if (key.has_prefix ("android/")) {
                var package = key.substring ("android/".length);
                var android = new DesktopAppInfo ("waydroid." + package + ".desktop");
                return android != null ? android.get_display_name () : package;
            }
            if (key.has_prefix ("app/")) {
                var parts = key.split ("/");
                id = parts.length > 1 ? parts[1] : "";
            }
            // The program's own entry first: others may start the same program for something else
            var own = new DesktopAppInfo ((id != "" ? id : Path.get_basename (key)) + ".desktop");
            if (own != null) {
                return own.get_display_name ();
            }
            foreach (var app in AppInfo.get_all ()) {
                var desktop = app as DesktopAppInfo;
                if (desktop != null && desktop.should_show ()
                    && (id != "" ? desktop.get_string ("X-Flatpak") == id
                                                 : Environment.find_program_in_path (desktop.get_executable ()) == key)) {
                    return desktop.get_display_name ();
                }
            }
            return id != "" ? id : Path.get_basename (key);
        }

        private async void app_refused (string key) {
            var notification = new Notification (_("%s is blocked").printf (app_name (key)));
            notification.set_body (_("This app isn’t allowed on your account."));
            notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
            try {
                if (yield (yield system ()).can_ask ()) {
                    notification.add_button_with_target_value (_("Ask a Parent"), "app.ask-app",
                                                               new Variant.string (key));
                }
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
            send_notification ("blocked-" + Checksum.compute_for_string (ChecksumType.SHA1, key), notification);
        }

        private async void ask_for_app (string key) {
            var id = "blocked-" + Checksum.compute_for_string (ChecksumType.SHA1, key);
            var notification = new Notification (_("Asked a parent about %s").printf (app_name (key)));
            notification.set_body (_("You are told when they answer."));
            try {
                yield (yield system ()).ask_app (key);
            } catch (GLib.Error e) {
                DBusError.strip_remote_error (e);
                notification = new Notification (_("Could not ask a parent"));
                notification.set_body (e.message);
            }
            notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
            send_notification (id, notification);
        }

        private void load_announced () {
            try {
                string contents;
                FileUtils.get_contents (announced_path, out contents);
                foreach (unowned var line in contents.split ("\n")) {
                    var fields = line.split (" ");
                    if (fields.length == 2) {
                        announced[fields[0]] = fields[1];
                    }
                }
            } catch (FileError e) {
                debug ("%s", e.message);
            }
        }

        private void save_announced () {
            var contents = new StringBuilder ();
            announced.foreach ((id, state) => contents.append_printf ("%s %s\n", id, state));
            try {
                FileUtils.set_contents (announced_path, contents.str);
            } catch (FileError e) {
                warning ("%s", e.message);
            }
        }

        private async void refresh () {
            try {
                var parser = new Json.Parser ();
                parser.load_from_data (yield (yield system ()).get_requests ());
                var found = new HashTable<string, Json.Object> (str_hash, str_equal);
                foreach (var element in parser.get_root ().get_array ().get_elements ()) {
                    var item = element.get_object ();
                    var request = item.get_object_member ("request");
                    request.set_string_member ("device", str (item, "device"));
                    found[str (request, "id")] = request;
                }
                requests = found;
            } catch (GLib.Error e) {
                debug ("Could not read the requests: %s", e.message);
                return;
            }

            requests.foreach ((id, request) => announce (id, request));
            // Answered elsewhere, withdrawn or expired
            foreach (var id in announced.get_keys_as_array ()) {
                // "key:…" marks what has been said about a computer, not a request
                if (!id.has_prefix ("key:") && requests[id] == null) {
                    announced.remove (id);
                    close (id);
                }
            }
            first_look = false;
            save_announced ();
        }

        private void close (string id) {
            withdraw_notification (id);
            var window = windows[id];
            if (window != null) {
                windows.remove (id);
                window.destroy ();
            }
        }

        private static string str (Json.Object object, string member) {
            var node = object.get_member (member);
            return node != null && node.get_value_type () == typeof (string) ? node.get_string () : "";
        }

        private static bool incoming (Json.Object request) {
            return request.get_boolean_member ("incoming");
        }

        /* What a parent should know before approving an app that can get round the website filter, else "" */
        private static string warning_of (Json.Object request) {
            if (str (request, "kind") == "install" && str (request, "warning") == "web") {
                return _("Website blocking works in this app, but it can be bypassed from the command line or by typing a website's number address. Approving it means the filter is no longer a guarantee.");
            }
            return "";
        }

        /* What an AI feature a child asks for is called (AiPolicy.FEATURES) */
        private static string ai_feature (string feature) {
            switch (feature) {
                case "ask":
                    return _("AI chat and Ask");
                case "creative":
                    return _("Creative AI apps");
                case "agents":
                    return _("AI agents");
                case "cloud":
                    return _("AI providers on the internet");
                case "agent-installs":
                    return _("Installing coding agents");
                default:
                    return _("Downloading AI models");
            }
        }

        /* A few words on what is asked for */
        private static string what (Json.Object request) {
            switch (str (request, "kind")) {
                case "ai":
                    return _("Use: %s").printf (ai_feature (str (request, "detail")));
                case "website":
                    return _("Visit %s").printf (str (request, "detail"));
                case "install":
                    if (str (request, "upgrade") == "yes") {
                        return _("Update %s").printf (str (request, "message"));
                    }
                    if (str (request, "upgrade") == "allow") {
                        return _("Allow %s").printf (str (request, "message"));
                    }
                    return _("Install %s").printf (str (request, "message"));
                case "app":
                    return _("Use %s").printf (str (request, "message"));
                case "time":
                    return duration (int.parse (str (request, "detail").split ("|")[0]));
                default:
                    return str (request, "message");
            }
        }

        private void announce (string id, Json.Object request) {
            var state = str (request, "state");
            if (incoming (request)) {
                if (state != "waiting") {
                    announced[id] = state;
                    close (id);
                } else if (first_look || announced[id] == null) {
                    // Also what arrived while signed out and is still waiting
                    announced[id] = state;
                    var notification = new Notification (_("%s asks for permission").printf (str (request, "person")));
                    var warning = warning_of (request);
                    notification.set_body (_("On %s: %s").printf (str (request, "device"), what (request))
                                           + (warning != "" ? "\n" + _("Can get round website limits") : ""));
                    notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
                    notification.set_default_action_and_target_value ("app.review", new Variant.string (id));
                    notification.set_priority (NotificationPriority.HIGH);
                    send_notification (id, notification);
                }
                return;
            }

            if (state == "waiting" || announced[id] == state) {
                return;
            }
            announced[id] = state;
            string title, body = what (request);
            switch (state) {
                case "approved":
                    if (str (request, "kind") == "install") {
                        title = _("Your parent approved");
                        body = _("Installing %s").printf (str (request, "message"));
                    } else {
                        title = _("Approved, try again");
                        body = _("Within the next hour: %s").printf (body);
                    }
                    break;
                case "declined":
                    title = _("Your parent said no");
                    break;
                case "done":
                    // A password prompt that was still open has closed by itself
                    if (str (request, "kind") == "prompt") {
                        return;
                    }
                    if (str (request, "kind") == "time") {
                        title = _("You have more time");
                        last_remaining = int64.MAX;
                        withdraw_notification ("screen-time");
                    } else if (str (request, "kind") == "ai") {
                        title = _("You can now use: %s").printf (ai_feature (str (request, "detail")));
                    } else if (str (request, "kind") == "app") {
                        title = _("You can now use %s").printf (str (request, "message"));
                    } else if (str (request, "kind") == "install" && str (request, "action") == "android") {
                        title = _("You can now install %s").printf (str (request, "message"));
                    } else if (str (request, "kind") == "install" && str (request, "upgrade") == "allow") {
                        title = _("%s is allowed").printf (str (request, "message"));
                    } else if (str (request, "kind") == "install" && str (request, "upgrade") == "yes") {
                        title = _("%s is updated").printf (str (request, "message"));
                    } else if (str (request, "kind") == "install") {
                        title = _("%s is installed").printf (str (request, "message"));
                    } else {
                        title = _("You can now visit %s").printf (str (request, "detail"));
                    }
                    body = _("Your parent approved");
                    break;
                default:
                    title = _("Could not do what your parent approved");
                    break;
            }
            var notification = new Notification (title);
            notification.set_body (body);
            notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
            send_notification (id, notification);
        }

        /* What the app catalog on the child's computer says about who the app is for */
        private static string rating (Json.Object request) {
            var age = str (request, "age");
            if (age == "") {
                return _("No age rating");
            }
            var rated = age == "0" ? _("Rated for all ages") : _("Rated for ages %s and up").printf (age);
            return str (request, "over") == "true"
                ? _("%s, which is above the limit set for %s").printf (rated, str (request, "person"))
                : rated;
        }

        private static Icon request_icon (Json.Object request) {
            var data = str (request, "icon");
            if (data != "") {
                try {
                    return Gdk.Texture.from_bytes (new Bytes (Base64.decode (data)));
                } catch (GLib.Error e) {
                    debug ("%s", e.message);
                }
            }
            return new ThemedIcon ("com.oculusdesktop.settings.screentime-limits");
        }

        private void show_request (string id) {
            var shown = windows[id];
            if (shown != null) {
                shown.present ();
                return;
            }
            var request = requests[id];
            if (request == null || !incoming (request) || str (request, "state") != "waiting") {
                // Clicked before the requests were read, or too late
                if (first_look) {
                    refresh.begin ((obj, res) => {
                        refresh.end (res);
                        if (requests[id] != null) {
                            show_request (id);
                        }
                    });
                }
                return;
            }

            var dialog = new Granite.MessageDialog (
                _("%s asks for permission").printf (str (request, "person")),
                _("On %s: %s").printf (str (request, "device"), what (request)),
                request_icon (request),
                Gtk.ButtonsType.NONE
            );
            dialog.custom_bin.orientation = Gtk.Orientation.VERTICAL;
            dialog.custom_bin.spacing = 6;
            var detail = str (request, "kind") == "time" || str (request, "kind") == "ai" ? "" : str (request, "detail");
            if (str (request, "kind") == "install" && str (request, "action") == "android") {
                detail = _("Android app %s").printf (detail.substring ("android/".length));
            } else if (str (request, "kind") == "install") {
                detail = _("%s from %s").printf (detail, str (request, "action"));
                var warning = warning_of (request);
                if (warning != "") {
                    var box = new Gtk.Box (Gtk.Orientation.HORIZONTAL, 12);
                    box.add_css_class (Granite.CssClass.CARD);
                    box.margin_bottom = 6;
                    var icon = new Gtk.Image.from_icon_name ("dialog-warning") { valign = Gtk.Align.START, icon_size = Gtk.IconSize.LARGE, margin_top = 12, margin_start = 12 };
                    var text = new Gtk.Label (warning) { wrap = true, max_width_chars = 46, xalign = 0, margin_top = 12, margin_bottom = 12, margin_end = 12 };
                    text.add_css_class (Granite.CssClass.ERROR);
                    box.append (icon);
                    box.append (text);
                    dialog.custom_bin.append (box);
                }
                // What the app may do outside its sandbox, before anything else
                foreach (unowned var line in Family.Access.lines (str (request, "access"))) {
                    var row = new Gtk.Label ("• " + line) { wrap = true, max_width_chars = 50, xalign = 0 };
                    dialog.custom_bin.append (row);
                }
                dialog.custom_bin.append (new Gtk.Label (rating (request)) {
                    wrap = true,
                    max_width_chars = 50,
                    xalign = 0
                });
            } else if (str (request, "kind") == "website") {
                detail = _("%s, blocked as: %s").printf (detail, str (request, "message"));
            }
            if (detail != "") {
                // Exactly what would happen, as the computer itself saw it
                var label = new Gtk.Label (detail) {
                    selectable = true,
                    wrap = true,
                    wrap_mode = Pango.WrapMode.WORD_CHAR,
                    max_width_chars = 50,
                    xalign = 0
                };
                label.add_css_class (Granite.CssClass.MONOSPACE);
                dialog.custom_bin.append (label);
            }
            var error_label = new Gtk.Label (null) { wrap = true, xalign = 0, visible = false, max_width_chars = 50 };
            error_label.add_css_class (Granite.CssClass.ERROR);
            dialog.custom_bin.append (error_label);

            dialog.add_button (_("Decline"), Gtk.ResponseType.REJECT);
            var approve = dialog.add_button (_("Approve"), Gtk.ResponseType.ACCEPT);
            approve.add_css_class (Granite.CssClass.SUGGESTED);
            dialog.response.connect ((response) => {
                if (response != Gtk.ResponseType.ACCEPT && response != Gtk.ResponseType.REJECT) {
                    windows.remove (id);
                    dialog.destroy ();
                    return;
                }
                answer.begin (id, response == Gtk.ResponseType.ACCEPT, dialog, error_label);
            });
            windows[id] = dialog;
            add_window (dialog);
            dialog.present ();
        }

        private async void answer (string id, bool approve, Gtk.Window dialog, Gtk.Label error_label) {
            dialog.sensitive = false;
            error_label.visible = false;
            try {
                yield (yield system ()).answer_request (id, approve);
                close (id);
            } catch (GLib.Error e) {
                DBusError.strip_remote_error (e);
                error_label.label = e.message;
                error_label.visible = true;
                dialog.sensitive = true;
            }
        }

        public static int main (string[] args) {
            Intl.setlocale (LocaleCategory.ALL, "");
            Intl.bindtextdomain (GETTEXT_PACKAGE, LOCALEDIR);
            Intl.textdomain (GETTEXT_PACKAGE);
            return new Agent ().run (args);
        }
    }
}
