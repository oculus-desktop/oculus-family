/* What AI a supervised account may use, and the lock that holds it. A parent allows each feature separately; nothing is
 * allowed until then.
 *
 * The lock is a file only root can change, /var/lib/oculus-family-ai/<uid>, with one allowed feature per line. The model
 * service (OculusModels.Enabled) and Marble's AiGate read it, so the account's own GSettings value (com.oculusdesktop.ai
 * enabled) cannot turn anything back on. A file that exists means "only these"; no file means nobody restricts the
 * account. malcontent blocks what no setting can: Drift, Atelier, Cabinet and the agent launcher. */
namespace Family {
    using OculusLink;

    public class AiPolicy : Object {
        public const string DIR = "/var/lib/oculus-family-ai";
        /* Chat and Ask in every app, creative apps (Drift, Atelier, Cabinet), agents, downloading models, and cloud providers */
        public const string[] FEATURES = { "ask", "creative", "agents", "downloads", "cloud", "agent-installs" };
        public const string[] CREATIVE_APPS = {
            "com.oculusdesktop.Drift", "com.oculusdesktop.Atelier", "com.oculusdesktop.Cabinet"
        };
        public const string AGENT_PROGRAM = "/usr/bin/oculus-agent";

        /* What `new AiPolicy ()` uses; a test points it at a folder of its own */
        public static string default_dir = DIR;

        public string dir { get; construct; }

        public AiPolicy (string? dir = null) {
            Object (dir: dir ?? default_dir);
        }

        public string path (uint uid) {
            return Path.build_filename (dir, uid.to_string ());
        }

        /* Only known features, once each, in the order of FEATURES */
        public static string[] sanitize (string[] features) {
            string[] kept = {};
            foreach (unowned var feature in FEATURES) {
                if (feature in features) {
                    kept += feature;
                }
            }
            return kept;
        }

        /* The features allowed, or null if the account is not restricted */
        public string[]? read (uint uid) {
            string text;
            try {
                FileUtils.get_contents (path (uid), out text);
            } catch (FileError e) {
                return e.code == FileError.NOENT ? null : new string[0];
            }
            string[] listed = {};
            foreach (var line in text.split ("\n")) {
                listed += line.strip ();
            }
            return sanitize (listed);
        }

        public bool allows (uint uid, string feature) {
            var list = read (uid);
            return list == null || feature in list;
        }

        public void write (uint uid, string[] features) throws GLib.Error {
            DirUtils.create_with_parents (dir, 0755);
            FileUtils.chmod (dir, 0755);
            var text = "# Written by oculus-familyd. What a parent allows this account; change it in Screen Time & Limits.\n"
                + string.joinv ("\n", sanitize (features)) + "\n";
            FileUtils.set_contents_full (path (uid), text, -1, FileSetContentsFlags.CONSISTENT, 0644);
        }

        /* Adds a feature: false if it was already allowed */
        public bool allow (uint uid, string feature) throws GLib.Error {
            if (!(feature in FEATURES)) {
                throw new LinkError.INVALID ("Unknown AI feature");
            }
            var list = read (uid) ?? new string[0];
            if (feature in list) {
                return false;
            }
            list += feature;
            write (uid, list);
            return true;
        }

        /* The account is no longer supervised */
        public void release (uint uid) {
            FileUtils.unlink (path (uid));
        }

        /* A program or Flatpak ref of a blocked list that stands for a feature, else "" */
        public static string feature_of (string key) {
            if (key == AGENT_PROGRAM) {
                return "agents";
            }
            var parts = key.split ("/");
            if (parts.length == 4 && parts[0] == "app" && parts[1] in CREATIVE_APPS) {
                return "creative";
            }
            return "";
        }

        /* Everything malcontent should block while these features are not allowed. `refs` are the installed Flatpak
         * refs ("app/ID/arch/branch"). */
        public static string[] blocks_for (string[] allowed, string[] refs) {
            string[] keys = {};
            if (!("agents" in allowed)) {
                keys += AGENT_PROGRAM;
            }
            if (!("creative" in allowed)) {
                foreach (unowned var ref_name in refs) {
                    if (feature_of (ref_name) == "creative") {
                        keys += ref_name;
                    }
                }
            }
            return keys;
        }

        /* The refs of the creative apps that are installed on this computer */
        public static string[] installed_refs () {
            string[] refs = {};
            foreach (unowned var id in CREATIVE_APPS) {
                var app = Path.build_filename ("/var/lib/flatpak/app", id);
                try {
                    var arches = Dir.open (app);
                    string? arch;
                    while ((arch = arches.read_name ()) != null) {
                        var branches = Dir.open (Path.build_filename (app, arch));
                        string? branch;
                        while ((branch = branches.read_name ()) != null) {
                            refs += "app/%s/%s/%s".printf (id, arch, branch);
                        }
                    }
                } catch (FileError e) {
                    // Not installed
                }
            }
            return refs;
        }
    }
}
