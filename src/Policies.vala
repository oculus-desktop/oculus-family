/* A user's policies, as text that can travel between computers: malcontent's session limits, blocked apps and web
 * filter, the service's own weekend hours and whether activity is recorded. Writing needs the revision of what is being replaced. */
namespace Family {
    using OculusLink;

    public class Policies : Object {
        public const string[] KINDS = { "limits", "apps", "web", "week", "activity", "ai" };

        private Mct.Manager manager;
        private TimeKeeper time_keeper;
        private ActivityLog activity;
        private AiPolicy ai;
        private AppBlocks blocks;

        public Policies (DBusConnection bus, TimeKeeper time_keeper, ActivityLog activity, AiPolicy? ai = null) {
            this.ai = ai ?? new AiPolicy ();
            blocks = new AppBlocks (bus);
            this.time_keeper = time_keeper;
            this.activity = activity;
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
                case "week":
                    return time_keeper.week.get_plan ((uint) uid);
                case "activity":
                    var builder = new VariantBuilder (VariantType.VARDICT);
                    builder.add ("{sv}", "record", new Variant.boolean (activity.recording ((uint) uid)));
                    return builder.end ();
                case "ai":
                    // The AI features a parent has allowed; an account nobody restricted has them all
                    var allowed = ai.read ((uint) uid) ?? AiPolicy.FEATURES;
                    var ai_builder = new VariantBuilder (VariantType.VARDICT);
                    ai_builder.add ("{sv}", "allowed", new Variant.strv (allowed));
                    return ai_builder.end ();
                default:
                    throw new LinkError.INVALID ("Unknown policy");
            }
        }

        public async Variant write (uid_t uid, string kind, string text, string base_revision) throws GLib.Error {
            var current = yield read (uid, kind);
            if (revision (current) != base_revision) {
                throw new LinkError.REFUSED (_("These settings were changed on that computer in the meantime."));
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
                case "week":
                    time_keeper.week.set_plan ((uint) uid, value);
                    yield time_keeper.apply_week ((uint) uid, true);
                    break;
                case "activity":
                    var record = value.lookup_value ("record", VariantType.BOOLEAN);
                    if (record == null) {
                        throw new LinkError.INVALID ("Unknown policy");
                    }
                    activity.set_recording ((uint) uid, record.get_boolean ());
                    break;
                case "ai":
                    var features = value.lookup_value ("allowed", new VariantType ("as"));
                    if (features == null) {
                        throw new LinkError.INVALID ("Unknown policy");
                    }
                    var allowed = AiPolicy.sanitize (features.dup_strv ());
                    ai.write ((uint) uid, allowed);
                    yield blocks.sync_ai (uid, allowed, true);
                    break;
            }
            return yield read (uid, kind);
        }
    }
}
