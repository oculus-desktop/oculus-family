/* Different hours at weekends. malcontent holds one daily schedule and one daily limit, so both sets are kept here and
 * the service writes the one for the day into malcontent. Each account's plan is an a{sv}, empty for an account
 * whose days are all alike:
 *
 *   Scheduled b, Budgeted b, Weekdays (uuu), Weekend (uuu): start and end in seconds of the day, seconds per day
 */
namespace Family {
    using OculusLink;

    /* One day's limits, as malcontent takes them */
    public class DayHours : Object {
        public bool scheduled;
        public uint start;
        public uint end;
        public bool budgeted;
        public uint daily;
    }

    public class Week : Object {
        private const uint DAY = 24 * 60 * 60;

        private string path;
        private HashTable<uint, Variant> plans = new HashTable<uint, Variant> (direct_hash, direct_equal);

        public Week (string state_dir) {
            path = Path.build_filename (state_dir, "weekends.json");
            load ();
        }

        public static Variant none () {
            return new VariantBuilder (new VariantType ("a{sv}")).end ();
        }

        public Variant get_plan (uint uid) {
            unowned var plan = plans[uid];
            return plan != null ? plan : none ();
        }

        public uint[] accounts () {
            uint[] ids = {};
            plans.foreach ((uid) => ids += uid);
            return ids;
        }

        /* An empty plan forgets the account's */
        public void set_plan (uint uid, Variant plan) throws GLib.Error {
            if (plan.n_children () == 0) {
                plans.remove (uid);
            } else {
                check (plan);
                plans[uid] = plan;
            }
            save ();
        }

        private static void check (Variant plan) throws GLib.Error {
            var flag = VariantType.BOOLEAN;
            if (plan.lookup_value ("Scheduled", flag) == null || plan.lookup_value ("Budgeted", flag) == null) {
                throw new IOError.INVALID_ARGUMENT ("Not a week of hours");
            }
            foreach (unowned var kind in new string[] { "Weekdays", "Weekend" }) {
                var hours = plan.lookup_value (kind, new VariantType ("(uuu)"));
                if (hours == null) {
                    throw new IOError.INVALID_ARGUMENT ("Not a week of hours");
                }
                uint start, end, daily;
                hours.get ("(uuu)", out start, out end, out daily);
                if (start >= end || end > DAY || daily > DAY) {
                    throw new IOError.INVALID_ARGUMENT ("The end of a day’s hours has to be after their start");
                }
            }
        }

        /* The limits of `date`, or null for an account without a plan. A day starts as the kind of day it is (Saturday
         * and Sunday are the weekend), and ends as the kind of night that follows it (Friday and Saturday are). */
        public DayHours? on (uint uid, DateTime date) {
            unowned var plan = plans[uid];
            if (plan == null) {
                return null;
            }
            var weekday = date.get_day_of_week ();
            var morning = weekday >= 6 ? "Weekend" : "Weekdays";
            var night = weekday == 5 || weekday == 6 ? "Weekend" : "Weekdays";

            var day = new DayHours () {
                scheduled = plan.lookup_value ("Scheduled", VariantType.BOOLEAN).get_boolean (),
                budgeted = plan.lookup_value ("Budgeted", VariantType.BOOLEAN).get_boolean ()
            };
            uint start, end, daily, other_start, other_end, other_daily;
            plan.lookup_value (morning, new VariantType ("(uuu)")).get ("(uuu)", out start, out end, out daily);
            plan.lookup_value (night, new VariantType ("(uuu)"))
                .get ("(uuu)", out other_start, out other_end, out other_daily);
            day.start = start;
            // Hours so unlike that the two don't meet: keep the day's own
            day.end = other_end > start ? other_end : end;
            day.daily = daily;
            return day;
        }

        private void load () {
            var parser = new Json.Parser ();
            try {
                parser.load_from_file (path);
                var object = parser.get_root ().get_object ();
                foreach (var name in object.get_members ()) {
                    var plan = Variant.parse (new VariantType ("a{sv}"), object.get_string_member (name));
                    check (plan);
                    plans[(uint) uint64.parse (name)] = plan;
                }
            } catch (FileError.NOENT e) {
                // Nobody has a plan yet
            } catch (GLib.Error e) {
                warning ("Could not read the weekend hours: %s", e.message);
            }
        }

        private void save () throws GLib.Error {
            var builder = new Json.Builder ();
            builder.begin_object ();
            plans.foreach ((uid, plan) => builder.set_member_name (uid.to_string ()).add_string_value (plan.print (true)));
            builder.end_object ();
            var generator = new Json.Generator () { root = builder.get_root () };
            FileUtils.set_contents_full (path, generator.to_data (null), -1, FileSetContentsFlags.CONSISTENT, 0600);
        }
    }
}
