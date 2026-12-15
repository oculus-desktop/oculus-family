# oculus-family

Parental controls across devices on a tailnet, for Oculus Desktop. `oculus-familyd` (root, `com.oculusdesktop.Family1`)
links a parent's computer to a child's; Screen Time & Limits is its client.

- Linking: on the child's computer an administrator invites one of the tailnet's devices; on that device the parent
  adds the computer within a day and chooses a password. No codes.
- The parent gets a `parent-<name>` account there: administrator, hidden from the login screen, refused at local
  screens (the image's PAM rules for the `oculus-remote-admin` group), usable over SSH and Remote Desktop.
- While linked, only that account can authorize turning Tailscale off, changing its server or removing the link.
- Requests are HTTP on the Tailscale address (port 47632), signed with per-link keys; `tailscaled` names the device.

## Managing from the parent's computer

Screen Time & Limits lists each supervised account under its computer's name, with the same Screen Time, Internet and
Applications tabs as a local one.

- The child's `oculus-familyd` answers `policy` (the three malcontent policies and the account's applications) and
  `set-policy`, only for the accounts that parent supervises. Replies are signed like requests.
- A change names the revision it was based on and is refused if the policy changed in the meantime.
- Changing needs the parent's password (remembered for a few minutes). The computer has to be reachable; while it
  isn't, the last answer is shown read-only.

## Websites

Blocking itself is malcontent's web filter. This package adds the lists on offer (`data/filter-lists.json`, from
[HaGeZi dns-blocklists](https://github.com/hagezi/dns-blocklists), GPL-3.0), makes their updates daily, and answers the
browser's "why is this blocked?" and "allow it" through `oculus-family-agent` (`com.oculusdesktop.FamilyAgent`, the only
name the sandboxed browser may talk to). Allowing needs an administrator password.

Sandboxed apps are filtered too: the patched Flatpak in `oculus-desktop/packages` (`specs/oculus-flatpak`) puts the
filter into every sandbox with network access, whatever the app's permissions or overrides say. Not covered: runtimes
with glibc older than 2.38, and 32-bit programs.

## Asking a parent

A supervised account's password prompts, blocked websites and app installs offer to ask. The request goes to the
parent's computer directly, or waits on any other Oculus computer on the tailnet, or on the
[relay container](relay/README.md), until both have been on.

## Screen time and blocked apps

These apply to any account with limits, linked to a parent or not.

- **Counting:** the service counts the time each limited account's session is in front and unlocked (not asleep), per
  day, in `/var/lib/oculus-family/usage.json`. malcontent holds the limits: a daily time span, a time per day, or both.
- **Running out:** notifications at 15, 5 and 1 minutes; then the screen locks, and 10 minutes later the session ends.
- **Sign-in and unlock:** `pam_oculus_family` refuses both while the time is up. It is in `greetd` (account) and, before
  the password, in the lock screen's stacks. It lets everyone in if the service can't be reached. `pam_malcontent` is no
  longer used: it fixes the session's end at sign-in, which more time could not move.
- **More time:** 15, 30, 60 minutes or the rest of the day, asked from the warning, the lock screen or the login screen.
  It counts from when the parent approves; a request answered on a later day does nothing.
- **Blocked apps:** Flatpak refuses its own (and, patched, tells the agent). For built-in apps the service refuses the
  program's execution with a fanotify permission event, so it holds for every way of starting it. Either way the child
  is told and can ask a parent. Not covered: a copy of a program in the home folder, programs of other names, scripts run
  by an interpreter.

Limits: someone who boots other media, or has `sudo`, can undo all of it.

```sh
meson setup build && ninja -C build && meson test -C build
```

## View Screen

A parent can look at a supervised account's screen while its user is signed in. `oculus-familyd` asks that session's
agent over the system bus, and the agent starts `gnome-remote-desktop-daemon --oculus-assist` on port 3391: a
view-only mirror of the main screen that accepts the parent's Tailscale address only, with a password made for that
one time. The session is not locked, and a notification says who is looking until they leave.

## Remote desktop

"Open Desktop" gives a parent their own Pantheon session on the child's computer, without touching the screen in use.
`oculus-familyd` starts `oculus-remote-desktop@parent-<name>.service`, a login session with a headless Gala, and the
agent in it serves it on port 3390 the same way as View Screen, with control. It ends five minutes after the parent
disconnects. Only the Oculus plug connects to it: the password is made for each connection, so other RDP clients
can't.

## Weekend hours

`malcontent` has one daily schedule and one daily limit. For different hours at weekends the service keeps both sets and
writes the day's into `malcontent`: when the day changes, at startup, and before it answers whether an account may sign
in. Weekend hours start on Saturday and Sunday mornings and end on Friday and Saturday nights; the weekend's daily time
is for Saturday and Sunday.

## Age ratings

Screen Time & Limits sets an age limit on an account as `malcontent`'s OARS filter, which Flatpak enforces on installs.
A request to install carries the app's rating and icon from the child's own app catalog, and says when the rating is
above the limit. With a linked parent every install still asks, whatever the rating.

## App usage

For accounts with Screen Time limits, or managed by a parent from another computer, the service keeps four weeks of
which app was in front, when and for how long. Screen Time & Limits shows it under Activity: to the account itself,
to administrators of the computer, and to the linked parent (read live from the child's computer, not copied).

The window manager (`oculus-gala`, `UsageReporter`) says what is in front with `ReportFocus`, on each change and
every 30 seconds; only `/usr/bin/gala` is listened to. The time itself is the service's own screen time count, so
when nothing is reported it shows as "Not reported". Kept in `/var/lib/oculus-family/app-usage.json`, root only.

Limits: websites, commands run in Terminal and background apps are not listed. The names are only as good as what runs
in the child's session: a child who writes code could make Gala report the wrong app (Screen Time itself does not
depend on these reports).

## Activity history

For supervised accounts the service also keeps four weeks of what was watched, visited and opened, in which app and
when, as the account's activity log (`oculus-activity`) passes it on. A file goes by name, without where it is.
Recording is on; only the parent can turn it off, from their own computer, and nothing on the child's computer clears
this copy. It is deleted when the last parent link for the account is removed. Kept in
`/var/lib/oculus-family/activity.json`, root only.

These are what programs in the account say. A child who can run their own programs can add to the list or keep the
activity log from reporting.
