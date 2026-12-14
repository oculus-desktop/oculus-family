#pragma once

#include <glib.h>

typedef void (*FamilyGuardDenied) (guint uid, const char *path, gpointer user_data);

gboolean family_guard_start (FamilyGuardDenied denied, gpointer user_data, GError **error);
void family_guard_set (const guint *uids, char **paths, int n);
