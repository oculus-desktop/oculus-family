/* The account a linked parent uses on the child's computer: an administrator that can only sign in from elsewhere
 * (SSH, Remote Desktop). PAM refuses its group at the local screens, and the login screen doesn't list it. */
namespace Family.RemoteAdmin {
    using OculusLink;

    public const string GROUP = "oculus-remote-admin";
    /* Variables so that tests can point them at a folder of their own */
    public unowned string accounts_dir = "/var/lib/AccountsService/users";
    public unowned string merged_dir = "/var/lib/oculus-family/merged";
    public unowned string homed_dir = "/var/lib/systemd/home";

    private async string run (string[] command, string? input = null) throws GLib.Error {
        var flags = SubprocessFlags.STDOUT_PIPE | SubprocessFlags.STDERR_PIPE;
        if (input != null) {
            flags |= SubprocessFlags.STDIN_PIPE;
        }
        var program = Path.get_basename (command[0]);
        var process = new Subprocess.newv (command, flags);
        string? output, errors;
        yield process.communicate_utf8_async (input, null, out output, out errors);
        if (!process.get_successful ()) {
            throw new LinkError.FAILED ("%s: %s", program, (errors ?? "").strip ());
        }
        return output ?? "";
    }

    /* "parent-alex" from a full name or login; a number is added if the name is taken */
    public string account_name (string person, GenericSet<string> taken) {
        var first = new StringBuilder ();
        unichar c;
        for (var i = 0; person.get_next_char (ref i, out c);) {
            if (c.isspace () || c == '@' || c == '.') {
                if (first.len > 0) {
                    break;
                }
            } else if (c < 128 && c.isalnum ()) {
                first.append_unichar (c.tolower ());
            }
        }
        var suffix = first.len > 0 ? first.str : "admin";
        var base_name = "parent-" + (suffix.length > 20 ? suffix.substring (0, 20) : suffix);
        var name = base_name;
        for (var i = 2; taken.contains (name); i++) {
            name = "%s-%d".printf (base_name, i);
        }
        return name;
    }

    public bool valid_password_hash (string hash) {
        // What crypt() produces: no ':' or newline, which would reach into other fields of the shadow file
        return Regex.match_simple ("^\\$[a-z0-9]{1,2}\\$[./A-Za-z0-9$=,]{20,200}$", hash);
    }

    public bool valid_ssh_key (string key) {
        return key == "" || Regex.match_simple ("^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp[0-9]+|sk-ssh-ed25519@openssh\\.com) [A-Za-z0-9+/=]+( [^\\n\\r]{0,200})?$", key);
    }

    public async string create (string person, string password_hash, string ssh_key) throws GLib.Error {
        if (!valid_password_hash (password_hash) || !valid_ssh_key (ssh_key)) {
            throw new LinkError.INVALID ("Bad password hash or SSH key");
        }

        var taken = new GenericSet<string> (str_hash, str_equal);
        foreach (var line in (yield run ({ "getent", "passwd" })).split ("\n")) {
            var colon = line.index_of_char (':');
            if (colon > 0) {
                taken.add (line.substring (0, colon));
            }
        }
        var account = account_name (person, taken);
        var display = person.replace (":", " ").replace (",", " ").replace ("\n", " ").strip ();

        // Before the account exists, so the login screen and Users settings never list it
        var entry = Path.build_filename (accounts_dir, account);
        DirUtils.create_with_parents (accounts_dir, 0700);
        FileUtils.set_contents_full (entry, "[User]\nSystemAccount=true\n", -1, FileSetContentsFlags.CONSISTENT, 0600);

        yield run ({ "useradd", "--create-home", "--shell", "/bin/bash", "--groups", "wheel," + GROUP,
                     "--comment", "%s (Remote Administrator)".printf (display), account });
        try {
            yield set_credentials (account, password_hash, ssh_key);
        } catch (GLib.Error e) {
            yield remove (account);
            throw e;
        }
        return account;
    }

    /* The password and SSH key a parent signs in with; also used when the same parent links again. */
    public async void set_credentials (string account, string password_hash, string ssh_key) throws GLib.Error {
        if (!account.has_prefix ("parent-") || !valid_password_hash (password_hash) || !valid_ssh_key (ssh_key)) {
            throw new LinkError.INVALID ("Bad password hash or SSH key");
        }
        yield run ({ "chpasswd", "--encrypted" }, "%s:%s\n".printf (account, password_hash));
        if (ssh_key != "") {
            // As that user, so nothing in its home is written as root. Replaces the key of the earlier link.
            yield run ({ "runuser", "-u", account, "--", "sh", "-c",
                         "umask 077 && mkdir -p ~/.ssh && cat > ~/.ssh/authorized_keys" }, ssh_key + "\n");
        }
    }

    public async void remove (string account) throws GLib.Error {
        if (!account.has_prefix ("parent-")) {
            throw new LinkError.INVALID ("Not a remote administrator account: %s", account);
        }
        try {
            yield run ({ "loginctl", "terminate-user", account });
        } catch (GLib.Error e) {
            // Not signed in
        }
        try {
            yield run ({ "userdel", "--remove", "--force", account });
        } finally {
            FileUtils.unlink (Path.build_filename (accounts_dir, account));
        }
    }

    /* Two parent accounts of one person become one: `drop`'s sign-in keys are added to `keep`, and its home folder is
     * moved aside (not deleted) before it is removed. */
    public async void merge (string keep, string drop) throws GLib.Error {
        if (!keep.has_prefix ("parent-") || !drop.has_prefix ("parent-") || keep == drop) {
            throw new LinkError.INVALID ("Not remote administrator accounts");
        }
        // getpwnam gives back one shared buffer: copy what is needed before the next lookup
        unowned var dropped = Posix.getpwnam (drop);
        if (dropped == null) {
            return;
        }
        var home = dropped.pw_dir.dup ();
        if (Posix.getpwnam (keep) == null) {
            throw new LinkError.INVALID ("No such account: %s", keep);
        }
        string keys = "";
        try {
            FileUtils.get_contents (Path.build_filename (home, ".ssh", "authorized_keys"), out keys);
        } catch (FileError e) {
            // No keys to bring
        }
        var wanted = new StringBuilder ();
        foreach (var line in keys.split ("\n")) {
            if (line.strip () != "" && valid_ssh_key (line.strip ())) {
                wanted.append (line.strip ()).append_c ('\n');
            }
        }
        if (wanted.len > 0) {
            // As the kept account, with what it has already: only lines it lacks
            yield run ({ "runuser", "-u", keep, "--", "sh", "-c",
                         "umask 077 && mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && " +
                         "while IFS= read -r l; do grep -qxF -- \"$l\" ~/.ssh/authorized_keys || echo \"$l\" >> ~/.ssh/authorized_keys; done" },
                       wanted.str);
        }
        try {
            yield run ({ "loginctl", "terminate-user", drop });
        } catch (GLib.Error e) {
            // Not signed in
        }
        DirUtils.create_with_parents (merged_dir, 0700);
        var moved = Path.build_filename (merged_dir, "%s-%lld".printf (drop, new DateTime.now_utc ().to_unix ()));
        if (FileUtils.test (home, FileTest.IS_DIR)) {
            yield run ({ "mv", "--", home, moved });
        }
        try {
            yield run ({ "userdel", "--force", drop });
        } finally {
            FileUtils.unlink (Path.build_filename (accounts_dir, drop));
        }
        message ("Merged %s into %s; its home is in %s", drop, keep, moved);
    }

    /* A supervised user can't stay an administrator: it could undo everything. */
    public async void make_standard (string user) throws GLib.Error {
        var groups = (yield run ({ "id", "--name", "--groups", "--", user })).strip ().split (" ");
        if (!("wheel" in groups)) {
            return;
        }
        if (FileUtils.test (Path.build_filename (homed_dir, "%s.identity".printf (user)), FileTest.EXISTS)) {
            yield run ({ "/usr/libexec/oculus-set-homed-admin", user, "standard" });
        } else {
            yield run ({ "gpasswd", "--delete", user, "wheel" });
        }
    }
}

namespace Family {
    public class RealAccountOps : Object, AccountOps {
        public async void merge (string keep, string drop) throws GLib.Error {
            yield RemoteAdmin.merge (keep, drop);
        }
    }
}
