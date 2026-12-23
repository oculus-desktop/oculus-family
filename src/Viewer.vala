/* A parent's way into this session. The system service asks for it here, and the screen sharing server is started a
 * second time beside the user's own, with a password that only this connection gets. In a child's session that is
 * "View Screen": view-only, and the person being looked at is told for as long as the parent is there. In a parent's
 * own off-screen desktop on a child's computer it has control, and the session ends a while after they leave. */
namespace Family {
    using OculusLink;

    [DBus (name = "com.oculusdesktop.FamilyViewer")]
    public class Viewer : Object {
        private const string SERVER = "/usr/libexec/gnome-remote-desktop-daemon";
        private const string NOTIFICATION = "screen-viewed";
        /* How long an off-screen desktop waits for its owner to come back, with what they had open */
        private const int LINGER = 300;

        /* The off-screen desktop is done with */
        public signal void abandoned ();

        private unowned Application application;
        private Subprocess? server = null;
        private uint deadline = 0;
        private uint lingering = 0;
        private bool control = false;

        public Viewer (Application application) {
            this.application = application;
        }

        /* `address` is the parent's on the tailnet: nothing else is let in. Returns the certificate's fingerprint once
         * the server takes connections. Only the system can call this (com.oculusdesktop.Family1.conf). */
        public async void start (string person, string address, string password, bool control,
                                 out string fingerprint) throws GLib.Error {
            stop ();
            cancel_linger ();
            this.control = control;

            var directory = Path.build_filename (Environment.get_user_runtime_dir (), "oculus-assist");
            DirUtils.create_with_parents (directory, 0700);
            var cert = Path.build_filename (directory, "tls.crt");
            var key = Path.build_filename (directory, "tls.key");
            var openssl = new Subprocess (
                SubprocessFlags.STDERR_SILENCE,
                "openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-days", "2",
                "-subj", "/CN=%s".printf (Environment.get_host_name ()), "-keyout", key, "-out", cert
            );
            yield openssl.wait_check_async ();
            fingerprint = fingerprint_of (cert);

            var launcher = new SubprocessLauncher (SubprocessFlags.STDIN_PIPE | SubprocessFlags.STDOUT_PIPE);
            launcher.setenv ("OCULUS_ASSIST_CERT", cert, true);
            launcher.setenv ("OCULUS_ASSIST_KEY", key, true);
            launcher.setenv ("OCULUS_ASSIST_PEER", address, true);
            if (control) {
                launcher.setenv ("OCULUS_ASSIST_CONTROL", "1", true);
            }
            var port = control ? DESKTOP_PORT : ASSIST_PORT;
            var started = launcher.spawnv ({ SERVER, "--oculus-assist", "--rdp-port", port.to_string () });
            server = started;
            // Not on the command line, where every account could read it
            var input = started.get_stdin_pipe ();
            yield input.write_all_async ("parent\n%s\n".printf (password).data, Priority.DEFAULT, null, null);
            yield input.close_async ();

            var output = new DataInputStream (started.get_stdout_pipe ());
            give_up_after (15);
            string? line;
            while ((line = yield output.read_line_async ()) != null && line != "ready") {}
            if (line == null || server != started) {
                finish (started);
                throw new IOError.FAILED (_("The screen could not be shared."));
            }

            // For the parent's viewer to connect
            give_up_after (60);
            follow.begin (started, output, person);
        }

        private async void follow (Subprocess started, DataInputStream output, string person) {
            try {
                string? line;
                while ((line = yield output.read_line_async ()) != null && server == started) {
                    if (line == "connected") {
                        cancel_deadline ();
                        if (control) {
                            continue;
                        }
                        var notification = new Notification (
                            person != "" ? _("%s is looking at your screen").printf (person)
                                         : _("A parent is looking at your screen")
                        );
                        notification.set_body (_("They can see it until they close the window."));
                        notification.set_icon (new ThemedIcon ("com.oculusdesktop.settings.screentime-limits"));
                        notification.set_priority (NotificationPriority.URGENT);
                        application.send_notification (NOTIFICATION, notification);
                    } else if (line == "disconnected") {
                        break;
                    }
                }
            } catch (GLib.Error e) {
                debug ("%s", e.message);
            }
            finish (started);
        }

        /* The parent has left, or never came, unless another connection has taken over since */
        private void finish (Subprocess started) {
            if (server != started) {
                return;
            }
            stop ();
            if (control) {
                lingering = Timeout.add_seconds (LINGER, () => {
                    lingering = 0;
                    abandoned ();
                    return Source.REMOVE;
                });
            }
        }

        private void cancel_linger () {
            if (lingering != 0) {
                Source.remove (lingering);
                lingering = 0;
            }
        }

        public void stop_all () {
            stop ();
        }

        private void stop () {
            cancel_deadline ();
            if (server != null) {
                server.force_exit ();
                server = null;
                application.withdraw_notification (NOTIFICATION);
            }
        }

        private void give_up_after (int seconds) {
            cancel_deadline ();
            deadline = Timeout.add_seconds (seconds, () => {
                deadline = 0;
                finish (server);
                return Source.REMOVE;
            });
        }

        private void cancel_deadline () {
            if (deadline != 0) {
                Source.remove (deadline);
                deadline = 0;
            }
        }

        /* As FreeRDP's /cert:fingerprint takes it */
        private static string fingerprint_of (string path) throws GLib.Error {
            string pem;
            FileUtils.get_contents (path, out pem);
            var start = pem.index_of ("-----BEGIN CERTIFICATE-----");
            var end = pem.index_of ("-----END CERTIFICATE-----");
            if (start < 0 || end < start) {
                throw new IOError.INVALID_DATA ("No certificate");
            }
            start += "-----BEGIN CERTIFICATE-----".length;
            var der = Base64.decode (pem.substring (start, end - start).replace ("\n", "").replace ("\r", ""));
            var hex = Checksum.compute_for_data (ChecksumType.SHA256, der);
            var pairs = new StringBuilder ();
            for (int i = 0; i < hex.length; i += 2) {
                if (i > 0) {
                    pairs.append_c (':');
                }
                pairs.append (hex.substring (i, 2));
            }
            return pairs.str;
        }
    }
}
