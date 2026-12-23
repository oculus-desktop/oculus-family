/* One person's parent computers share one parent account on a supervised computer. When two computers of one
 * parent are paired and both are linked to the same child's computer, each has its own account there
 * (parent-justin, parent-justin-2). The parent computers agree on a record that names both links, each signs it with
 * its own link's key, and the first sends it, sealed, as a "merge-account" message. The supervised computer checks
 * both signatures against the keys it already holds for those two links, so neither parent can merge the other's
 * account alone, and a merge between two different people is not possible: it needs both. */
namespace Family {
    using OculusLink;

    public class MergeRecord : Object {
        /* The pairing of the two parent computers (oculus-pairing's id): who agreed */
        public string pairing { get; set; default = ""; }
        /* The supervised computer, by its node id */
        public string device { get; set; default = ""; }
        /* The two links as the supervised computer knows them */
        public string link_a { get; set; default = ""; }
        public string link_b { get; set; default = ""; }
        public string nonce { get; set; default = ""; }
        public int64 created { get; set; default = 0; }

        /* What is signed: the same bytes on every computer */
        public string to_text () {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("created").add_int_value (created);
            builder.set_member_name ("device").add_string_value (device);
            builder.set_member_name ("link-a").add_string_value (link_a);
            builder.set_member_name ("link-b").add_string_value (link_b);
            builder.set_member_name ("nonce").add_string_value (nonce);
            builder.set_member_name ("pairing").add_string_value (pairing);
            builder.end_object ();
            var generator = new Json.Generator ();
            generator.root = builder.get_root ();
            return generator.to_data (null);
        }

        public static MergeRecord parse (string text) throws LinkError {
            var object = parse_object (text);
            return new MergeRecord () {
                pairing = str (object, "pairing"), device = str (object, "device"), link_a = str (object, "link-a"),
                link_b = str (object, "link-b"), nonce = str (object, "nonce"), created = num (object, "created")
            };
        }
    }

    public class MergeMessage : Object {
        public static string build (MergeRecord record, string sign_secret_a, string sign_secret_b) {
            var text = record.to_text ();
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("type").add_string_value ("merge-account");
            builder.set_member_name ("record").add_string_value (text);
            builder.set_member_name ("sig-a").add_string_value (sign (text, sign_secret_a));
            builder.set_member_name ("sig-b").add_string_value (sign (text, sign_secret_b));
            builder.end_object ();
            return to_json (builder.get_root ());
        }
    }

    /* What the supervised computer does with accounts: a seam, so that the decision can be tested without root */
    public interface AccountOps : Object {
        /* Moves everything of `drop` onto `keep` and removes `drop`; its home goes to the merged folder */
        public abstract async void merge (string keep, string drop) throws GLib.Error;
    }

    public class AccountMerger : Object {
        public const int64 MAX_AGE = 7 * 24 * 3600;

        private Store store;
        private AccountOps ops;

        public AccountMerger (Store store, AccountOps ops) {
            this.store = store;
            this.ops = ops;
        }

        /* Applies a "merge-account" message that arrived over `via`, a parent link. Returns the account kept, or ""
         * if there was nothing to do. */
        public async string apply (Link via, Json.Object message, string my_device, int64 now) throws GLib.Error {
            var text = str (message, "record");
            var record = MergeRecord.parse (text);
            if (record.device != my_device) {
                throw new LinkError.REFUSED ("Not meant for this computer");
            }
            if (via.id != record.link_a && via.id != record.link_b) {
                throw new LinkError.REFUSED ("Not sent by one of the two");
            }
            if (record.link_a == record.link_b || record.created > now + MAX_CLOCK_SKEW || record.created < now - MAX_AGE) {
                throw new LinkError.REFUSED ("Not a current agreement between two parents");
            }
            var a = store.find (record.link_a);
            var b = store.find (record.link_b);
            if (a == null || b == null || !a.parent || !b.parent) {
                throw new LinkError.REFUSED ("Not parents of this computer");
            }
            // The same person: the same Tailscale user. Each signed with the key it has held since linking.
            if (a.tailnet_user != b.tailnet_user || a.tailnet_user == "") {
                throw new LinkError.REFUSED ("Not the same person");
            }
            if (!verify (text, str (message, "sig-a"), a.peer_sign_key) || !verify (text, str (message, "sig-b"), b.peer_sign_key)) {
                throw new LinkError.REFUSED ("Both parents have to agree");
            }
            if (a.account == b.account) {
                return "";
            }
            // The older account keeps the history, the links and the home
            var keep = a.created <= b.created ? a : b;
            var drop = keep == a ? b : a;
            var dropped = drop.account;
            yield ops.merge (keep.account, dropped);
            drop.account = keep.account;
            store.save ();
            return keep.account;
        }
    }
}
