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
            return assemble (text, sign (text, sign_secret_a), sign (text, sign_secret_b));
        }

        public static string assemble (string text, string sig_a, string sig_b) {
            var builder = new Json.Builder ();
            builder.begin_object ();
            builder.set_member_name ("type").add_string_value ("merge-account");
            builder.set_member_name ("record").add_string_value (text);
            builder.set_member_name ("sig-a").add_string_value (sig_a);
            builder.set_member_name ("sig-b").add_string_value (sig_b);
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

    /* A call to the other computer of a pairing, over oculus-pairing's signed channel */
    public interface PeerCaller : Object {
        public abstract async Json.Object call (Json.Object request) throws GLib.Error;
    }

    /* Hands a finished message to the courier, sealed for the supervised computer of `link` */
    public interface MessageSender : Object {
        public abstract void send_text (Link link, string payload);
    }

    /* The two parent computers agreeing. `uid` is the local account that is paired; only links it owns count. */
    public class MergeExchange : Object {
        private Store store;

        public MergeExchange (Store store) {
            this.store = store;
        }

        private Gee.ArrayList<Link> links_of (int uid) {
            var found = new Gee.ArrayList<Link> ();
            foreach (var link in store.links) {
                if (!link.parent && link.owner_uid == uid) {
                    found.add (link);
                }
            }
            return found;
        }

        /* On the computer that starts: for each supervised computer both are linked to, one message to it. Returns
         * how many were sent. */
        public async int start (int uid, string pairing, PeerCaller peer, MessageSender sender, int64 now) throws GLib.Error {
            var request = new Json.Object ();
            request.set_string_member ("op", "merge-offer");
            request.set_string_member ("pairing", pairing);
            var devices = new Json.Array ();
            foreach (var link in links_of (uid)) {
                var entry = new Json.Object ();
                entry.set_string_member ("device", link.device_id);
                entry.set_string_member ("link", link.id);
                devices.add_object_element (entry);
            }
            request.set_array_member ("devices", devices);
            var offer = yield peer.call (request);
            var sent = 0;
            foreach (var element in offer.get_array_member ("links").get_elements ()) {
                var theirs = element.get_object ();
                Link? mine = null;
                foreach (var link in links_of (uid)) {
                    if (link.device_id == str (theirs, "device")) {
                        mine = link;
                    }
                }
                if (mine == null || mine.id == str (theirs, "link")) {
                    continue;
                }
                var record = new MergeRecord () {
                    pairing = pairing, device = mine.device_id, link_a = mine.id, link_b = str (theirs, "link"),
                    nonce = random_id (), created = now
                };
                var text = record.to_text ();
                var ask = new Json.Object ();
                ask.set_string_member ("op", "merge-sign");
                ask.set_string_member ("record", text);
                var signed = yield peer.call (ask);
                sender.send_text (mine, MergeMessage.assemble (text, sign (text, mine.my_sign_secret), str (signed, "sig")));
                sent++;
            }
            return sent;
        }

        /* On the other computer: answers what start () asks */
        public string answer (int uid, Json.Object request, int64 now) throws GLib.Error {
            var op = str (request, "op");
            var reply = new Json.Object ();
            if (op == "merge-offer") {
                var links = new Json.Array ();
                foreach (var element in request.get_array_member ("devices").get_elements ()) {
                    var device = str (element.get_object (), "device");
                    foreach (var link in links_of (uid)) {
                        if (link.device_id == device) {
                            var entry = new Json.Object ();
                            entry.set_string_member ("device", device);
                            entry.set_string_member ("link", link.id);
                            links.add_object_element (entry);
                        }
                    }
                }
                reply.set_array_member ("links", links);
            } else if (op == "merge-sign") {
                var text = str (request, "record");
                var record = MergeRecord.parse (text);
                Link? mine = null;
                foreach (var link in links_of (uid)) {
                    if (link.id == record.link_b && link.device_id == record.device) {
                        mine = link;
                    }
                }
                if (mine == null || record.created > now + MAX_CLOCK_SKEW || record.created < now - 600) {
                    throw new LinkError.REFUSED ("Not one of my links, or not current");
                }
                reply.set_string_member ("sig", sign (text, mine.my_sign_secret));
            } else {
                throw new LinkError.INVALID ("Unknown request");
            }
            var node = new Json.Node (Json.NodeType.OBJECT);
            node.set_object (reply);
            return to_json (node);
        }
    }
}
