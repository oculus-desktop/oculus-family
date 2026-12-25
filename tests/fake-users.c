/* The accounts the tests see: these take the place of libc's look-ups in the test program, so that nothing depends on
 * who the machine running it knows. "me" is whoever runs the test, which the bus reports by number. */
#include <grp.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const struct {
    const char *name;
    long uid;
    const char *gecos;
} accounts[] = {
    { "me", -1, "Morgan Example,,," },
    { "kid", 41001, "Kit Example,Room 1" },
    { "sam", 41500, "" },
    { "parent-alex", 41600, "Alex (Remote Administrator)" },
    { "parent-jo", 41601, "Jo (Remote Administrator)" },
    { "grownup", 41700, "Gale Example" },
    { "greetd", 990, "" },
    { "root", 0, "" },
};
#define COUNT (sizeof accounts / sizeof accounts[0])

static struct passwd *entry (size_t i) {
    static struct passwd result;
    static char name[64], gecos[128], dir[4096];
    const char *base = getenv ("FAKE_DIR");
    snprintf (name, sizeof name, "%s", accounts[i].name);
    snprintf (gecos, sizeof gecos, "%s", accounts[i].gecos);
    snprintf (dir, sizeof dir, "%s/home-%s", base ? base : "/nonexistent", name);
    result.pw_name = name;
    result.pw_gecos = gecos;
    result.pw_dir = dir;
    result.pw_uid = accounts[i].uid < 0 ? geteuid () : (uid_t) accounts[i].uid;
    result.pw_gid = result.pw_uid;
    result.pw_shell = "/bin/sh";
    result.pw_passwd = "x";
    return &result;
}

struct passwd *getpwnam (const char *name) {
    for (size_t i = 0; i < COUNT; i++) {
        if (strcmp (accounts[i].name, name) == 0) {
            return entry (i);
        }
    }
    return NULL;
}

struct passwd *getpwuid (uid_t uid) {
    for (size_t i = 0; i < COUNT; i++) {
        if (entry (i)->pw_uid == uid) {
            return entry (i);
        }
    }
    return NULL;
}

static size_t cursor;

void setpwent (void) {
    cursor = 0;
}

void endpwent (void) {
    cursor = 0;
}

struct passwd *getpwent (void) {
    /* kid, sam and grownup: the people who sign in here */
    static const size_t listed[] = { 1, 2, 5 };
    return cursor < sizeof listed / sizeof listed[0] ? entry (listed[cursor++]) : NULL;
}

struct group *getgrnam (const char *name) {
    static struct group result;
    static char *members[] = { "grownup", NULL };
    if (strcmp (name, "wheel") != 0) {
        return NULL;
    }
    result.gr_name = "wheel";
    result.gr_mem = members;
    return &result;
}
