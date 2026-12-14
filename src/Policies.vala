/* A user's three policies in malcontent, as text that can travel between computers: session limits, blocked apps and
 * the web filter. Writing needs the revision of what is being replaced. */
namespace Family {
    public class Policies : Object {
        public const string[] KINDS = { "limits", "apps", "web" };

        private Mct.Manager manager;

        public Policies (DBusConnection bus) {
            manager = new Mct.Manager (bus);
        }

        public async Variant read (uid_t uid, string kind) throws GLib.Error {
            switch (kind) {
                case "limits":
                    var limits = yield manager.get_session_limits_async (uid, Mct.ManagerGetValueFlags.NONE, null);
                    return limits.serialize ();
                case "apps":
                    var apps = yield manager.get_app_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
                    return apps.serialize ();
                case "web":
                    var web = yield manager.get_web_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
                    return web.serialize ();
                default:
                    throw new Error.INVALID ("Unknown policy");
            }
        }

        public async Variant write (uid_t uid, string kind, string text, string base_revision) throws GLib.Error {
            var current = yield read (uid, kind);
            if (revision (current) != base_revision) {
                throw new Error.REFUSED (_("These settings were changed on that computer in the meantime."));
            }
            var value = Variant.parse (new VariantType ("a{sv}"), text);
            // Deserializing is what checks that it is a policy
            switch (kind) {
                case "limits":
                    yield manager.set_session_limits_async (
                        uid, Mct.SessionLimits.deserialize (value, uid), Mct.ManagerSetValueFlags.NONE, null);
                    break;
                case "apps":
                    yield manager.set_app_filter_async (
                        uid, Mct.AppFilter.deserialize (value, uid), Mct.ManagerSetValueFlags.NONE, null);
                    break;
                case "web":
                    yield manager.set_web_filter_async (
                        uid, Mct.WebFilter.deserialize (value, uid), Mct.ManagerSetValueFlags.NONE, null);
                    break;
            }
            return yield read (uid, kind);
        }
    }
}
