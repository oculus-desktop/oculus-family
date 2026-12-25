/* Stands in for app-guard.c, which needs fanotify and root: remembers what it was told to block. */
#include <stdio.h>
#include "app-guard.h"

static FamilyGuardDenied guard_denied;
static gpointer guard_data;
static GString *blocked;

gboolean family_guard_start (FamilyGuardDenied denied, gpointer user_data, GError **error) {
    guard_denied = denied;
    guard_data = user_data;
    return TRUE;
}

void family_guard_set (const guint *uids, char **paths, int n) {
    if (blocked == NULL) {
        blocked = g_string_new ("");
    }
    g_string_truncate (blocked, 0);
    for (int i = 0; i < n; i++) {
        g_string_append_printf (blocked, "%u:%s\n", uids[i], paths[i]);
    }
}

const char *fake_guard_blocked (void) {
    return blocked != NULL ? blocked->str : "";
}

void fake_guard_refuse (guint uid, const char *path) {
    guard_denied (uid, path, guard_data);
}
