/*
 * Refuses to start blocked programs. Flatpak apps are refused by Flatpak itself; nothing else in the system looks at
 * the blocked list, and launchers are only some of the ways to start a program. So the kernel asks us: a fanotify
 * permission event on the execution of each blocked file, answered for the account that is starting it.
 *
 * A thread of its own answers, from a table and nothing else: whoever starts a marked program waits for the answer,
 * the service itself included. If the service goes away the kernel allows everything again.
 *
 * SPDX-License-Identifier: GPL-3.0-or-later
 * SPDX-FileCopyrightText: 2026 Oculus Desktop
 */

#define _GNU_SOURCE /* O_LARGEFILE */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <unistd.h>

#include <gio/gio.h>

#include "app-guard.h"

typedef struct
{
  guint uid;
  char *path;
} Blocked;

typedef struct
{
  guint uid;
  char *path;
} Denial;

static int fan = -1;
static GMutex lock;
/* "device:inode" to the accounts it is blocked for */
static GHashTable *blocked;
static FamilyGuardDenied denied_callback;
static gpointer denied_data;

static void
blocked_free (gpointer data)
{
  Blocked *entry = data;
  g_free (entry->path);
  g_free (entry);
}

static void
list_free (gpointer data)
{
  g_slist_free_full (data, blocked_free);
}

static char *
key_of (const struct stat *info)
{
  return g_strdup_printf ("%llu:%llu", (unsigned long long) info->st_dev, (unsigned long long) info->st_ino);
}

static int
uid_of (pid_t pid)
{
  g_autofree char *path = g_strdup_printf ("/proc/%d/status", (int) pid);
  g_autofree char *contents = NULL;
  const char *line;

  if (!g_file_get_contents (path, &contents, NULL, NULL))
    return -1;
  line = strstr (contents, "\nUid:");
  return line != NULL ? atoi (line + 5) : -1;
}

static gboolean
tell (gpointer data)
{
  Denial *denial = data;

  denied_callback (denial->uid, denial->path, denied_data);
  g_free (denial->path);
  g_free (denial);
  return G_SOURCE_REMOVE;
}

static gboolean
refused (int fd, pid_t pid)
{
  struct stat info;
  g_autofree char *key = NULL;
  int uid;
  gboolean result = FALSE;

  if (fstat (fd, &info) != 0 || (uid = uid_of (pid)) < 0)
    return FALSE;
  key = key_of (&info);

  g_mutex_lock (&lock);
  for (GSList *item = g_hash_table_lookup (blocked, key); item != NULL; item = item->next)
    {
      Blocked *entry = item->data;
      if (entry->uid == (guint) uid)
        {
          Denial *denial = g_new0 (Denial, 1);
          denial->uid = entry->uid;
          denial->path = g_strdup (entry->path);
          g_idle_add (tell, denial);
          result = TRUE;
          break;
        }
    }
  g_mutex_unlock (&lock);
  return result;
}

static gpointer
answer (gpointer data)
{
  char buffer[4096] __attribute__ ((aligned (__alignof__ (struct fanotify_event_metadata))));

  for (;;)
    {
      ssize_t length = read (fan, buffer, sizeof buffer);
      const struct fanotify_event_metadata *event = (const void *) buffer;

      if (length < 0 && (errno == EINTR || errno == EAGAIN))
        continue;
      if (length <= 0)
        break;

      for (; FAN_EVENT_OK (event, length); event = FAN_EVENT_NEXT (event, length))
        {
          if (event->fd < 0)
            continue;
          if (event->mask & FAN_OPEN_EXEC_PERM)
            {
              struct fanotify_response response = {
                .fd = event->fd,
                .response = refused (event->fd, event->pid) ? FAN_DENY : FAN_ALLOW,
              };
              if (write (fan, &response, sizeof response) != sizeof response)
                g_warning ("Could not answer for process %d: %s", (int) event->pid, g_strerror (errno));
            }
          close (event->fd);
        }
    }

  g_warning ("No longer guarding apps: %s", g_strerror (errno));
  close (fan);
  fan = -1;
  return NULL;
}

gboolean
family_guard_start (FamilyGuardDenied callback, gpointer user_data, GError **error)
{
  denied_callback = callback;
  denied_data = user_data;
  blocked = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, list_free);
  fan = fanotify_init (FAN_CLASS_CONTENT | FAN_CLOEXEC, O_RDONLY | O_LARGEFILE | O_CLOEXEC);
  if (fan < 0)
    {
      g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errno), "fanotify: %s", g_strerror (errno));
      return FALSE;
    }
  g_thread_unref (g_thread_new ("app-guard", answer, NULL));
  return TRUE;
}

/* The whole of what is blocked: `paths[i]` for the account `uids[i]` */
void
family_guard_set (const guint *uids, char **paths, int n)
{
  GHashTable *next;
  GHashTableIter iter;
  gpointer key, value;

  if (fan < 0)
    return;

  next = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, list_free);
  for (int i = 0; i < n; i++)
    {
      struct stat info;
      Blocked *entry;
      char *file;
      GSList *list = NULL;
      gpointer old_key = NULL, old_list = NULL;

      if (stat (paths[i], &info) != 0 || !S_ISREG (info.st_mode))
        continue;
      if (fanotify_mark (fan, FAN_MARK_ADD, FAN_OPEN_EXEC_PERM, AT_FDCWD, paths[i]) != 0)
        {
          g_warning ("Could not guard %s: %s", paths[i], g_strerror (errno));
          continue;
        }
      entry = g_new0 (Blocked, 1);
      entry->uid = uids[i];
      entry->path = g_strdup (paths[i]);
      file = key_of (&info);
      if (g_hash_table_steal_extended (next, file, &old_key, &old_list))
        {
          list = old_list;
          g_free (old_key);
        }
      g_hash_table_insert (next, file, g_slist_prepend (list, entry));
    }

  g_mutex_lock (&lock);
  /* A mark left on a file no longer listed only costs a question that is answered "allow" */
  g_hash_table_iter_init (&iter, blocked);
  while (g_hash_table_iter_next (&iter, &key, &value))
    if (!g_hash_table_contains (next, key))
      {
        Blocked *entry = ((GSList *) value)->data;
        fanotify_mark (fan, FAN_MARK_REMOVE, FAN_OPEN_EXEC_PERM, AT_FDCWD, entry->path);
      }
  g_hash_table_unref (blocked);
  blocked = next;
  g_mutex_unlock (&lock);
}
