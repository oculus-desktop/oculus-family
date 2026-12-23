/* The parent's side: calls to a linked (or inviting) computer. Always to an address tailscaled gave for that device. */
namespace Family {
    using OculusLink;

    public class Client : OculusLink.Client {
        public Client () {
            // Starting a desktop takes the other computer a while
            base (PORT, { "desktop", "view-screen" });
        }

        /* A signed request on an existing link; the reply has to be signed by the other side of it */
        public async Json.Object call (Link link, string address, string method, Json.Object? args = null) throws GLib.Error {
            return yield call_signed (link.id, link.my_sign_secret, link.peer_sign_key, address, method, args);
        }
    }
}
