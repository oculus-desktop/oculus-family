/* A user's web filter in malcontent: what blocks a site, and allowing one. */
namespace Family {
    using OculusLink;

    public class WebFilters : Object {
        public static string cache_dir = "/var/cache/malcontent-webd";

        private DBusConnection bus;
        private Mct.Manager manager;
        public Catalog catalog = new Catalog ();

        public WebFilters (DBusConnection bus) {
            this.bus = bus;
            manager = new Mct.Manager (bus);
            try {
                catalog.load (Path.build_filename (DATADIR, "oculus-family", "filter-lists.json"));
            } catch (GLib.Error e) {
                warning ("No list catalog: %s", e.message);
            }
        }

        private bool in_list (string url, string domain) {
            try {
                var file = new MappedFile (Path.build_filename (cache_dir, SiteRules.cache_name (url)), false);
                return SiteRules.list_contains (file.get_contents (), file.get_length (), domain);
            } catch (FileError e) {
                return false;
            }
        }

        private static bool has (string[]? entries, string domain) {
            foreach (unowned var entry in entries) {
                if (SiteRules.normalize (entry) == domain) {
                    return true;
                }
            }
            return false;
        }

        /* "" if the filter lets `host` through, otherwise the reason it doesn't, to show to whoever asked */
        public async string reason (uid_t uid, string host) throws GLib.Error {
            var name = SiteRules.normalize (host);
            var filter = yield manager.get_web_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
            if (name == "" || filter.get_filter_type () == Mct.WebFilterType.NONE) {
                return "";
            }
            var allow_only = filter.get_filter_type () == Mct.WebFilterType.ALLOWLIST;
            var block_lists = filter.get_block_lists ();
            foreach (unowned var level in SiteRules.levels (name)) {
                if (has (filter.get_custom_allow_list (), level)) {
                    return "";
                }
                if (allow_only) {
                    continue;
                }
                if (has (filter.get_custom_block_list (), level)) {
                    return _("Added by your parent");
                }
                if (block_lists != null) {
                    var found = "";
                    block_lists.foreach ((id, url) => {
                        if (found == "" && in_list (url, level)) {
                            var category = catalog.find (id);
                            found = category != null ? category.name : id;
                        }
                    });
                    if (found != "") {
                        return found;
                    }
                }
            }
            return allow_only ? _("Only some websites are allowed") : "";
        }

        /* A copy of a filter to change and save: every field has to be carried over */
        private static Mct.WebFilterBuilder copy (Mct.WebFilter filter, string[] drop_blocked) {
            var builder = new Mct.WebFilterBuilder ();
            builder.set_filter_type (filter.get_filter_type ());
            builder.set_force_safe_search (filter.get_force_safe_search ());
            var block_lists = filter.get_block_lists ();
            if (block_lists != null) {
                block_lists.foreach ((id, url) => builder.add_block_list (id, url));
            }
            var allow_lists = filter.get_allow_lists ();
            if (allow_lists != null) {
                allow_lists.foreach ((id, url) => builder.add_allow_list (id, url));
            }
            foreach (unowned var entry in filter.get_custom_block_list ()) {
                if (!(SiteRules.normalize (entry) in drop_blocked)) {
                    builder.add_custom_block_list_entry (entry);
                }
            }
            foreach (unowned var entry in filter.get_custom_allow_list ()) {
                builder.add_custom_allow_list_entry (entry);
            }
            return builder;
        }

        /* Lets `host` through for this user: the domain and its "www.", since an entry on a list for the latter is
         * more specific than allowing the domain and would still win. */
        public async void allow (uid_t uid, string host) throws GLib.Error {
            var name = SiteRules.normalize (host);
            if (name.has_prefix ("www.") && name.index_of_char ('.', 4) > 0) {
                name = name.substring (4);
            }
            if (name == "" || !Mct.WebFilter.validate_domain_name (name)) {
                throw new LinkError.INVALID (_("That is not a website address."));
            }
            var filter = yield manager.get_web_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
            var names = new string[] { name, "www." + name };
            var builder = copy (filter, names);
            foreach (unowned var entry in names) {
                if (!has (filter.get_custom_allow_list (), entry)) {
                    builder.add_custom_allow_list_entry (entry);
                }
            }
            yield manager.set_web_filter_async (uid, builder.end (), Mct.ManagerSetValueFlags.NONE, null);
            yield update (uid);
        }

        /* Has malcontent compile the user's filter again, waiting if it is busy with another one */
        public async void update (uid_t uid) throws GLib.Error {
            for (var attempt = 0; ; attempt++) {
                try {
                    yield bus.call ("org.freedesktop.MalcontentWeb1", "/org/freedesktop/MalcontentWeb1",
                                    "org.freedesktop.MalcontentWeb1.Filtering", "UpdateFilters",
                                    new Variant ("(u)", (uint) uid), null, DBusCallFlags.NONE, 10 * 60 * 1000);
                    return;
                } catch (GLib.Error e) {
                    var name = DBusError.get_remote_error (e) ?? "";
                    // Turned off: there is nothing to compile
                    if (name.has_suffix (".Disabled")) {
                        return;
                    }
                    if (attempt >= 20 || !name.has_suffix (".Busy")) {
                        throw e;
                    }
                    Timeout.add_seconds (3, update.callback);
                    yield;
                }
            }
        }

        /* The catalog is how a list's address changes: move users' filters to the current one. */
        public async void refresh_addresses (owned uid_t[] uids) {
            foreach (var uid in uids) {
                try {
                    var filter = yield manager.get_web_filter_async (uid, Mct.ManagerGetValueFlags.NONE, null);
                    var block_lists = filter.get_block_lists ();
                    if (block_lists == null) {
                        continue;
                    }
                    var changed = false;
                    var builder = copy (filter, {});
                    block_lists.foreach ((id, url) => {
                        var category = catalog.find (id);
                        if (category != null && category.url != url) {
                            builder.add_block_list (id, category.url);
                            changed = true;
                        }
                    });
                    if (changed) {
                        yield manager.set_web_filter_async (uid, builder.end (), Mct.ManagerSetValueFlags.NONE, null);
                        yield update (uid);
                    }
                } catch (GLib.Error e) {
                    debug ("No web filter for %u: %s", (uint) uid, e.message);
                }
            }
        }
    }
}
