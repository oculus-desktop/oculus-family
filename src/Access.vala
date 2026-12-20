/* What an app that installs services on the computer may do, as a parent is told it. The facts come from the app's
 * signed policy by way of the child computer's own app catalog (oculus-app-services); apart from the policies'
 * descriptions the app cannot choose the words. Software shows the same. */
namespace Family.Access {
    public const string APPSTREAM_KEY = "com.oculusdesktop.services";
    /* Has to fit a sealed message beside the icon */
    public const int MAX_LENGTH = 8 * 1024;
    /* Sent in place of facts that are too long to send, so their absence is never silent */
    public const string UNLISTED = "unlisted";

    private static string[] strings (Json.Object object, string member) {
        string[] result = {};
        if (object.has_member (member)) {
            foreach (unowned var node in object.get_array_member (member).get_elements ()) {
                result += node.get_string () ?? "";
            }
        }
        return result;
    }

    private static Json.Object? parse (string facts) {
        try {
            var node = Json.from_string (facts);
            return node != null && node.get_node_type () == Json.NodeType.OBJECT ? node.get_object () : null;
        } catch (GLib.Error e) {
            return null;
        }
    }

    public static bool flag (Json.Object object, string member) {
        return object.has_member (member) && object.get_boolean_member (member);
    }

    /* What an approval is bound to, or "" */
    public static string digest (string facts) {
        var object = parse (facts);
        var value = object != null && object.has_member ("digest") ? object.get_string_member ("digest") : null;
        return value != null && Regex.match_simple ("^[0-9a-f]{64}$", value) ? value : "";
    }

    /* A few words for the request itself, so a parent's computer that knows nothing of access still sees it */
    public static string summary (string facts) {
        if (facts == "") {
            return "";
        }
        var object = parse (facts);
        if (object == null) {
            return _("installs parts that run outside the app");
        }
        if (flag (object, "root-helper") || strings (object, "commands").length > 0) {
            return _("runs as administrator");
        }
        return _("installs background services");
    }

    /* A policy's description in the reader's language, where the app has one */
    private static string description (Json.Object policy) {
        if (policy.has_member ("translations")) {
            var translations = policy.get_object_member ("translations");
            foreach (unowned var language in Intl.get_language_names ()) {
                if (translations.has_member (language)) {
                    return translations.get_string_member (language) ?? "";
                }
            }
        }
        return policy.get_string_member ("description") ?? "";
    }

    /* Without the translations, for facts too long to send with them */
    public static string untranslated (string facts) {
        var object = parse (facts);
        if (object == null) {
            return facts;
        }
        foreach (unowned var member in new string[] { "policies", "devices" }) {
            if (object.has_member (member)) {
                foreach (unowned var node in object.get_array_member (member).get_elements ()) {
                    node.get_object ().remove_member ("translations");
                }
            }
        }
        var root = new Json.Node.alloc ().init_object (object);
        return Json.to_string (root, false);
    }

    /* In an update, what goes beyond what was allowed before says so */
    private static string marked (Json.Object? object, string line, string member = "changed") {
        var changed = object != null && object.has_member (member) ? object.get_string_member (member) : "";
        if (changed == "new") {
            return _("New: %s").printf (line);
        }
        return changed == "changed" ? _("Changed: %s").printf (line) : line;
    }

    /* One line each, the warnings first. Empty only for an app that installs nothing. */
    public static string[] lines (string facts) {
        if (facts == "") {
            return {};
        }
        var object = parse (facts);
        if (object == null) {
            return { _("This app installs parts that run outside it, too many to list here. Look at it in Software on the child's computer before approving.") };
        }
        var changes = object.has_member ("changed") ? object.get_object_member ("changed") : null;
        string[] result = {};
        if (flag (object, "root-helper")) {
            result += marked (changes, _("Runs its own program as administrator: it can change anything on the computer"),
                              "root-helper");
        }
        var commands = strings (object, "commands");
        if (commands.length > 0) {
            result += marked (changes,
                              _("Runs system commands as administrator:\n%s").printf (string.joinv ("\n", commands)),
                              "commands");
        }
        if (flag (object, "host-mounts")) {
            result += marked (changes, _("Can attach folders and disks that other apps see"), "host-mounts");
        }
        var units = object.has_member ("units") ? strings (object, "units") : new string[0];
        if (units.length > 0) {
            result += marked (changes, _("Turns system services on and off: %s").printf (string.joinv (", ", units)),
                              "units");
        }
        if (object.has_member ("extensions") && strings (object, "extensions").length > 0) {
            result += marked (changes, _("Downloads optional parts of the app"), "extensions");
        }
        if (flag (object, "shares-folders")) {
            result += marked (changes, _("Makes folders you choose available to the app"), "shares-folders");
        }
        if (object.has_member ("devices")) {
            foreach (unowned var node in object.get_array_member ("devices").get_elements ()) {
                result += marked (node.get_object (), hardware (node.get_object ()));
            }
        }
        if (object.has_member ("policies")) {
            foreach (unowned var node in object.get_array_member ("policies").get_elements ()) {
                result += marked (node.get_object (), description (node.get_object ()));
            }
        }
        if (object.has_member ("services")) {
            foreach (unowned var node in object.get_array_member ("services").get_elements ()) {
                result += marked (node.get_object (), service (node.get_object ()));
            }
        }
        return result;
    }

    /* Which hardware, in our words: the app's own description only says what for */
    private static string hardware (Json.Object object) {
        string[] parts = {};
        var hid = strings (object, "hid").length;
        if (hid > 0) {
            parts += ngettext ("%d model of keyboard, mouse or similar device, so it can read what is typed or clicked on it",
                               "%d models of keyboards, mice or similar devices, so it can read what is typed or clicked on them",
                               hid).printf (hid);
        }
        var usb = strings (object, "usb").length;
        if (usb > 0) {
            parts += ngettext ("%d model of USB device", "%d models of USB devices", usb).printf (usb);
        }
        foreach (unowned var bus in strings (object, "buses")) {
            parts += bus == "smbus"
                ? _("the system management bus, which reaches parts of the mainboard and memory")
                : _("everything on the %s bus").printf (bus);
        }
        return _("Uses hardware directly (%s): %s").printf (description (object), string.joinv (" · ", parts));
    }

    private static string service (Json.Object object) {
        string[] parts = {
            flag (object, "system") ? _("Background service for the whole computer")
                : _("Background service, running as the child")
        };
        foreach (unowned var kind in strings (object, "activation")) {
            switch (kind) {
                case "persistent":
                    parts += _("always running");
                    break;
                case "dbus":
                    parts += _("started when the app needs it");
                    break;
                case "socket":
                    parts += _("started by a connection");
                    break;
                case "timer":
                    parts += _("runs on a schedule");
                    break;
            }
        }
        if (flag (object, "network")) {
            parts += _("uses the network");
        }
        var listen = strings (object, "listen");
        if (listen.length > 0) {
            parts += _("accepts connections on %s").printf (string.joinv (", ", listen));
        }
        var home = object.has_member ("home") ? object.get_string_member ("home") : "none";
        if (home != "none") {
            parts += home == "read-only" ? _("can read the child's files") : _("can read and change the child's files");
        }
        if (flag (object, "session-audio")) {
            parts += _("can play sound and listen to the microphone");
        }
        foreach (unowned var entry in strings (object, "paths")) {
            var path = entry.substring (0, entry.length - 3);
            parts += entry.has_suffix (":rw") ? _("can change files in %s").printf (path)
                : _("can read files in %s").printf (path);
        }
        var capabilities = strings (object, "capabilities");
        if (capabilities.length > 0) {
            parts += _("has administrator powers: %s").printf (string.joinv (", ", capabilities));
        }
        if (flag (object, "open-schedule")) {
            parts += _("its schedule can be changed without an administrator");
        }
        return string.joinv (" · ", parts);
    }
}
