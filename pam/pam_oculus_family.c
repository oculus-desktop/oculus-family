/*
 * pam_oculus_family: Screen Time at sign-in and unlock. Asks oculus-familyd whether the account may use the computer
 * now; the service knows the limits, what was used today and any extra time a parent gave. Unlike pam_malcontent it
 * sets no end time on the session, which could not be moved afterwards: the service watches running sessions itself.
 *
 * In `account` for sign-in; in `auth` (before the password) for lock screens, which only authenticate.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

#include <string.h>
#include <syslog.h>

#include <gio/gio.h>
#include <security/pam_ext.h>
#include <security/pam_modules.h>

static int
check (pam_handle_t *handle)
{
  const char *user = NULL;
  g_autoptr(GDBusConnection) bus = NULL;
  g_autoptr(GVariant) reply = NULL;
  g_autoptr(GError) error = NULL;
  gboolean allowed = TRUE;
  const char *message = NULL;

  if (pam_get_user (handle, &user, NULL) != PAM_SUCCESS || user == NULL || *user == '\0')
    return PAM_AUTH_ERR;

  /* Never lock out the way to repair the computer */
  if (strcmp (user, "root") == 0)
    return PAM_SUCCESS;

  bus = g_bus_get_sync (G_BUS_TYPE_SYSTEM, NULL, &error);
  if (bus != NULL)
    reply = g_dbus_connection_call_sync (bus, "com.oculusdesktop.Family1", "/com/oculusdesktop/Family1",
                                         "com.oculusdesktop.Family1", "CheckAccess", g_variant_new ("(s)", user),
                                         G_VARIANT_TYPE ("(bs)"), G_DBUS_CALL_FLAGS_NONE, 10000, NULL, &error);
  if (reply == NULL)
    {
      /* A broken service must not lock everyone out. A supervised child can't stop it. */
      pam_syslog (handle, LOG_WARNING, "Could not check screen time: %s", error->message);
      return PAM_SUCCESS;
    }

  g_variant_get (reply, "(b&s)", &allowed, &message);
  if (allowed)
    return PAM_SUCCESS;

  pam_error (handle, "%s", message);
  return PAM_AUTH_ERR;
}

PAM_EXTERN int
pam_sm_authenticate (pam_handle_t *handle, int flags, int argc, const char **argv)
{
  return check (handle);
}

PAM_EXTERN int
pam_sm_setcred (pam_handle_t *handle, int flags, int argc, const char **argv)
{
  return PAM_SUCCESS;
}

PAM_EXTERN int
pam_sm_acct_mgmt (pam_handle_t *handle, int flags, int argc, const char **argv)
{
  return check (handle);
}
