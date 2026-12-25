/* Starts oculus-familyd and puts it on the system bus. */
namespace Family {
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
}
