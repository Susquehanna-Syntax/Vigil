# Changelog

What changed in each Vigil release, newest first. Versions are `year.minor.patch`: a minor release can be any size, a
patch release fixes things. Business-only items say so; everything else is in every edition.

## 2027.1.0

**Breaking: the server runs as non-root**
- The server image now runs every app container as the unprivileged `vigil` user (uid 1000), not root. Gunicorn and
  every request it served used to run as UID 0, so a code-execution bug in the web app was an immediate root shell in a
  container that also mounts the shared images volume. Nothing else changes about how Vigil behaves.
- **Compose installs need no manual step**, but they do need one extra container on the upgrade: `docker compose up -d`
  runs a one-shot `volume-init` service first, as root, which hands the media, images, backups, staticfiles and secrets
  volumes to uid 1000 and then exits. It runs on every start but only touches files not already owned by uid 1000. The app
  services wait for it, so `docker compose up -d` stays the whole upgrade.
  - The recursive chown is what costs time: on an install with a large images volume expect the upgrade's first
    `docker compose up -d` to sit at `volume-init` for a while before Django starts. It is one-time work, and later starts only
    walk the tree.
- **Installs that don't use compose** fix each volume themselves, once, before starting 2027.1.0:

  ```bash
  docker run --rm -u 0 --entrypoint sh \
      -v vigil_media:/app/media \
      -v vigil_images:/var/lib/vigil/images \
      -v vigil_backups:/var/lib/vigil/backups \
      -v vigil_staticfiles:/app/staticfiles \
      -v vigil_secrets:/app/secrets \
      susquehannasyntax/vigil:2027.1.0 \
      -c 'chown -R 1000:1000 /app/media /var/lib/vigil/images /var/lib/vigil/backups /app/staticfiles /app/secrets && chmod 711 /app/secrets'
  ```

  Use the volume names your install actually has, and its own image. The secrets directory's mode (711: vigil writes
  into it and reads what is already there, without listing it) is re-applied by `volume-init` too.
- **`VIGIL_RUN_AS_ROOT` is gone.** It was the escape hatch that kept a root-owned volume working, and there is no root
  branch left for it to select. If it is set in your `.env`, delete the line: the variable is now simply unknown to the
  server, so it does nothing, and a container started as uid 0 fails at once with a message telling you to run
  `volume-init` (or to drop the `user:` override that put it there). A root-owned volume cannot be repaired from inside
  a non-root container — that is what the one-shot service above is for.
- **Every long-running service has a memory and CPU limit** (issue #69). The defaults are deliberately generous so an
  ordinary install never meets them, and each one is a variable in `.env`, so you can raise or lower any of them
  without editing `docker-compose.yml`:

  | Service | Memory | CPUs | Override |
  |---|---|---|---|
  | web (gunicorn) | 2 GB | 2 | `VIGIL_WEB_MEM` / `VIGIL_WEB_CPUS` |
  | celery-worker | 2 GB | 2 | `VIGIL_WORKER_MEM` / `VIGIL_WORKER_CPUS` |
  | celery-beat | 256 MB | 0.5 | `VIGIL_BEAT_MEM` / `VIGIL_BEAT_CPUS` |
  | db (TimescaleDB) | 2 GB | 2 | `VIGIL_DB_MEM` / `VIGIL_DB_CPUS` |
  | link (relay link) | 256 MB | 1 | `VIGIL_LINK_MEM` / `VIGIL_LINK_CPUS` |
  | redis | 256 MB | 1 | `VIGIL_REDIS_MEM` / `VIGIL_REDIS_CPUS` |
  | guacd (Web RDP) | 512 MB | 1 | `VIGIL_GUACD_MEM` / `VIGIL_GUACD_CPUS` |

  A container is OOM-killed at its memory limit rather than slowed, and the app inside it sees a plain restart — so on a
  host with less RAM than the table asks for, lower the limits rather than reading a crash as a bug. `db` sizes
  TimescaleDB's own caches to the memory it is given. The one-shot services (`volume-init`, `secrets`) are left unlimited on purpose: an OOM there would fail the
  upgrade itself.

**Agents sign their requests with a key of their own** (issue #66)
- An agent used to prove who it was with a token that never changed and that every relay on the way could read and use.
  From 2027.1 each agent makes its own key, which never leaves the host, and signs every request with it. Once the server
  confirms the key, the agent stops sending its token. Nothing to do: it happens at the first check-ins after the upgrade.
- **Older agents keep working.** `VIGIL_AGENT_LEGACY_BEARER` decides what a token without a signature may do. It is `all` in
  2027.1. Set it to `unkeyed` when your agents are upgraded, so a copied token is worthless for a host that signs. `checkin`
  gives older agents only their upgrade, and `off` refuses them. A later release tightens the default.
- The host page shows the key. An admin can replace it, revoke it (the host's sessions close and it waits for approval) or
  allow a new one, each with a 2FA code.
- **Changed: a host that reports a different machine ID waits for approval again**, with an alert. Before, its record moved to the
  other machine without a word. Expect this after you reinstall a system and keep its `agent.yml`, and for a machine that makes
  a new `/etc/machine-id` at each boot: give that one a fixed ID.
- Update your relays too. An older relay passes signed requests on, but while its link to Vigil is down it does not keep the
  check-ins of agents that no longer send a token.
- A host rebuilt by Vigil enrols its new key by itself.

**Backups of folders and Docker volumes** (off by default)
- The new Backups page lists every backup with what it copies, from which machine and where to. **New backup** asks one
  thing at a time: copy folders, copy the Docker volumes of a stack, or watch a backup that another tool makes.
- Copies go to storage places you name once and choose from after that, or to the storage Vigil's own backups go to.
  Files are encrypted on the host with a key per backup; the storage login never leaves the server.
- A folder is restored to a new folder, never over the old one. A volume is restored to a new volume, or in place: the
  backup is first unpacked and checked in full beside the volume in use, and what was there comes back if anything goes
  wrong. A copy can also be downloaded as a `.tar.gz`.
- A backup that fails, or that nobody made, raises an alert. A host allows it in its own `agent.yml`
  (`allow_folder_backup`, `allow_folder_restore`, `allow_volume_backup`, `allow_volume_restore`). Setup: `docs/backups.md`.
- A host or stack that still has copies can no longer be deleted: the keys that open them would go with it.
- Large downloads are now sent as they are read. The server used to put the whole file together in memory first.

**Remote control with RustDesk** (issue #97, off by default)
- See and use the screen of the person at a Windows, Linux or macOS computer, through a RustDesk relay you run
  yourself. That person is asked every time, sees a notice for as long as the session lasts, and can end it.
- A host offers it only when its own `agent.yml` says so (`remote_rustdesk`). RustDesk runs for the length of a session
  and is never installed as a service. The one-time password is encrypted to the host's own key.
- The **Remote control** page asks for a session, shows its ID and password once, follows it live and lists past ones.
  A host's Connect menu leads there too. Admins see every session on their sites, others their own.
- Starting a session takes a 2FA code, and every step is in the audit log. Setup: `docs/rustdesk.md`.

**HTTPS in one setting** (issue #70)
- `VIGIL_TLS_MODE` is `off` or `proxy`, and gives the six HTTPS variables their values. Unset, it follows `VIGIL_PUBLIC_URL`. A
  variable you set yourself still wins, and `docker-compose.yml` now passes all six to the container.
- **Changed for an `https://` public URL**: Vigil now trusts the proxy's forwarded headers, marks its cookies Secure, redirects
  plain HTTP that came through the proxy and sends one day of HSTS, without being told to. **Sign in at the public address from
  now on**: a sign-in at `http://<LAN address>:9200` no longer sticks. `VIGIL_SECURE_COOKIES=false` or `VIGIL_TLS_MODE=off` keeps it.
- Agents, relays and the health check are never redirected by the mode, so agents on a LAN address keep checking in.

**One container in full**
- On a host with a live connection, click a container's name to see its settings, last health checks, environment, storage,
  networks and ports, a live log you can search and download, and five minutes of CPU, memory, network and disk use.
- Environment values stay hidden until an admin shows them with a 2FA code. Reading a live log also takes an admin and a code,
  as it does everywhere else. Both are in the audit log.

**Status pages you can manage with a thousand machines**
- Status pages are a list now, and each one has its own page. Search for the machines and devices to show, by name, tag or
  site, instead of ticking them in one long list, and type the name visitors see beside each.
- A page shows **every machine**, also ones that join later, or **only what you choose**. A new page starts empty, so nothing
  appears on it that nobody chose. Pages you already have keep showing what they show.
- An empty page can no longer be made public, and leaving a page with unsaved changes asks first.

**Client reports** (Business, issue #105)
- **Client reports**, a tab of Reports, makes a monthly report for the people whose computers you look after. Choose a site, a title,
  the email addresses and a day of the month. Vigil then sends last month's uptime, problems, updates, security problems and
  backups, with your logo and color. Email must be set up in Settings.
- You can look at any month first, send it by hand, and open every month exactly as it was sent. The page has a button to
  print it or save it as a PDF.
- Admins of one site make reports for that site only. Every report made, changed, sent or deleted is in the audit log.

**Files page** (issue #98)
- Look through the folders of a Linux or macOS host, send a file to one or many hosts, and fetch one back. Admins only, and
  each takes a 2FA code. Browsing changes nothing on the host. It needs the 2027.1 agent, and `allow_remote_shell: true` in the
  host's `agent.yml` for browsing.
- The Transfers tab lists what is on its way, what arrived and what failed, and why. A fetched file can be downloaded for seven
  days.

**Fixed: waiting for a shell, a file or live containers**
- An agent waiting for a session was cut off after five seconds with a server error, over and over, so a session could
  take longer to open than it should. It now waits its full 25 seconds.

**Sign in with a passkey alone**
- **Sign in with a passkey** on the sign-in page needs no username, password or code. It only takes a passkey that asked
  for your PIN, fingerprint or face, and appears once somebody has added one in Settings.

**Fixed: dialogs and lists**
- A dialog you had moved could open behind its own blur the next time, and nothing could be clicked until a reload.
- A long scanner id no longer runs over the title in a host's vulnerabilities.

**Fixed: choosing an agent profile for a rebuild** (Business with sites)
- An install profile refused every agent profile you picked. It accepts the ones of your sites again.

**Fixed: getting a file back from a host through a relay**
- The agent sent the file in a way relays refuse. Hosts behind a relay need the 2027.1 agent for this.

**Breaking: file tasks stay out of folders other users can change**
- `write_file`, `create_directory`, `delete_path`, `copy_file`, `move_file` and `set_permissions` refuse a path inside
  a folder someone other than root can write (home folders, `/tmp`, group-writable shares) and a path through a symbolic
  link, unless root made that link, like `/etc` on macOS. If tasks on a host really manage files there, set
  `file_actions_allow_user_dirs: true` in that host's `agent.yml`.
- `allow_reprovision` counts only as an unquoted `true`. A quoted `"false"` used to turn it on (#89). A host that has
  `"true"` in quotes must drop the quotes to keep rebuilds working.
- An agent refuses a task dated more than ten minutes ahead of its own clock, so keep hosts on time sync.

**Logs**
- A Logs page under Security searches the log lines of every host in one place: the systemd journal, files in
  `/var/log`, the Windows event log and container output. Passwords and keys are blanked out before a line is stored.
- **What gets collected:** logs stay on a machine until a rule says to copy them. Six ready-made rules (errors, sign-ins,
  web servers, containers, Windows, disks) get you started. A rule names its machines by site, tag or hand, how serious a
  line must be, and what to leave out. You also choose how long lines are kept.
- The **Live** tab follows one host's log as it is written. Nothing it shows is stored. Operators and administrators can
  use it; viewers see collected lines only.
- A connected AI model can explain selected lines or a whole search, and draft a task or an alert rule. Nothing runs or
  is saved until you do it.
- **Reviews** have an AI model read the new lines on a schedule and raise an alert when it finds a problem. Automations
  can react to one. For administrators of the whole install.
- Collecting and live logs need agent 2027.1. `log_ship: false` in a host's `agent.yml` switches both off.

**Wizards**
- **A Wizards page** (Endpoint Management) asks a few questions, one step at a time, and makes a task, a playbook with
  what runs it, an automation or a policy from the answers. The last step says what will be made and how many machines it
  reaches. Five come with Vigil: clean up a full disk, install an app, new starter workstation, patch window and
  scheduled reboot.
- **Make your own without writing YAML:** build it once in the builder, choose **Save as a wizard** and tick what the
  wizard should ask. Wizards can also be duplicated, exported, imported and written by hand.
- **Open in the builder** takes the answers along, to change anything before it is made.

**Easier to use**
- **Big windows are gone.** Anything with many fields now asks one thing at a time and ends with a check: automations, waves,
  rollouts, deploys, policies, devices, alert rules, channels, install and agent profiles, reports and more.
- **Playbooks (with the flow chart first), stacks, tasks and the builders fill the page**, and all of them can be minimised while you look something up.
- **Click a name to open it.** Playbooks, baselines, automations, waves, rollouts and sites are cards; everything else you can do
  is under three dots.
- **Search wherever you pick** machines, tags, sites, rules or channels, and tick as many as you need.
- **Tick tasks** to archive them together or make a playbook of them, and tick rows of the task history to run a task again or
  download them as CSV. Both histories can be searched.
- **Compliance is rebuilt:** by machine, by rule and exceptions, each a list you can search and sort, with what passes as well as
  what fails. Pick machines to scan them now, and make one exception for several rules, machines or tags.
- **Your own compliance rules**, such as a service that must be off or a line in a file. Each is a check of a baseline, so
  Vigil can also fix it.
- **Client reports say what they send** (Business): choose the parts, and add charts from your own reports.

**Containers**
- Container pages update live from Docker on hosts with agent 2027.1 (`allow_live_docker`, on by default).
- Keyboard shortcuts: `j` and `k` move through the containers, `?` lists the rest. Notices are read out by screen readers.
- The Images, Volumes and Networks tabs are live too. Tick several to remove them at once; what is in use cannot be ticked.
- **Prune…** shows what would go and how much space that frees before you confirm, and can clear the build cache.
- **Pull image…** fetches an image. Removing or pruning volumes stays a task with its own 2FA code and one-minute wait.

**On a phone**
- The sidebar starts folded, so pages have room.

**Schedules and alerts**
- Automations, playbooks and policies keep a task's schedule window and retries (#112).
- An overnight window belongs to the day it opens: Friday 23:00 to 03:00 covers early Saturday, not early Friday. An end
  like 17:30 now means 17:30 (#113). Compliance scans follow the same rule.
- A rollout finishes a wave when some hosts report "not applicable" (#110).
- An acknowledged alert closes when the metric recovers (#114).
- Check-ins a relay held while offline add their readings on reconnect and no longer use up waiting tasks (#86).
- **Exceptions to an alert rule** (issue #96). The rule editor lists them: for one host or one tag, a different threshold,
  a different sustained-for time, or no alerts at all. A host's exception beats a tag's.
- **PagerDuty and Opsgenie channels** (issue #95). An alert opens an incident and its resolved notice closes it, one
  incident per alert. Atlassian shuts Opsgenie down on 5 April 2027.
- **Grouped offline notices obey channel routing** (issue #95). When 3 or more hosts of a site went offline together, a
  channel limited to certain tags or severities heard about all of them; now it hears only about the hosts it is routed to.
- **Escalation** (issue #95). An alert nobody acknowledges goes to more channels as time passes: up to 10 steps for one
  alert rule or one kind of device check, under Settings → Notifications.
- **Security requirements** (issue #103). Require antivirus, disk encryption or a limit on local administrators, per site
  or everywhere. Vigil alerts on each check a host fails, and exports the fleet's state as CSV.
- **Helpdesk templates** (issue #106). Windows: flush DNS, update group policy, reset the print spooler, reset Windows
  Update. macOS: flush DNS, clean up Homebrew. Both: collect a diagnostics zip (logs, OS version, network settings,
  services) to send on, never holding the agent's own settings.
- **Apple updates** (issue #104). A patch policy lists the updates macOS is offering each Mac, on the Software page, and
  installs them with the same deferral, approve and decline rules as Windows updates, restarting only when macOS asks
  to. On Apple silicon, a macOS upgrade itself can ask for an administrator's password; that update then fails and is
  reported.

**Machines**
- **Get a file from a host** (issue #98): an admin asks for one file, up to 25 MB, confirms with a 2FA code and downloads
  it. Password files, private keys and the agent's own secrets are refused. Needs agent 2027.1 (`upload_file`).
- **Count Windows Event Log entries** (issue #100): log watch rules on the Alerts page tell Windows agents which
  events to count (log, levels, event ids, provider, window), and each count comes back as an `eventlog / count` metric
  labelled with the rule's name. An alert rule's new `labels` field picks one series. The Security log is read only where
  the host's own `agent.yml` sets `allow_security_log: true`. Needs agent 2027.1 (`event_watch`).
- **Count error lines in Linux and FreeBSD logs** (issue #100): a log watch rule can also count journal or syslog errors that
  match a pattern, for one service or all of them. **Alert on it** next to a rule makes the alert for its count.
- **Backup jobs that report in:** any backup tool that can call a URL reports each run to Vigil (Backups page).
  A reported failure alerts at once, and so does a backup that has not succeeded in time. The list says what it covers and where it goes. Each has its own token,
  shown once and stored as a hash; a new token ends the old one.
- **Windows Server Backup and restic report themselves:** list them under `backup_watch` in a host's `agent.yml`, with the
  job's id and token, and the agent sends each job the time and result of its last run.
- **The builder:** one path from a few tasks to something that runs by itself. It opens from a hunt, an earlier run, a
  drifted baseline, vulnerabilities picked under By fix, or a new wizard. Pick what should happen,
  put it in order, choose the machines and choose when: now, in waves (all of them, or the wave groups you pick), always
  (makes a baseline), on a schedule or an event (makes an automation), or later (keeps a playbook). Every action has a form
  with hints, so nothing needs YAML. It says in words what will happen and what is still missing. Save it as a draft at any
  point; only you see your drafts, and nothing runs. For admins, with a two-factor code where the same thing takes one now.
- **It starts from what is there:** the steps or the machines are filled in already, or take an example or a playbook. With an AI provider set up, describe it in a sentence and Vigil
  drafts the steps. You check a draft before anything runs.
- **An automation can run on several machines picked by hand**, not only on one, a tag or all of them.
- **`check_service` with `expect: active` now fails when the service is not running.** The word in every example was ignored,
  and only `running` and `stopped` worked. Both spellings work now, any other is refused, and a task that always passed may
  start to fail because its service really is down. Needs the agent from this release.
- **A task can now do what the pages do to a machine:** run or restore a backup, change a local admin password, collect or
  change recovery keys, turn an account on or off, check or fix a baseline, run a CIS scan, lock or unlock a device, ask for
  a wipe, wake a machine. They work in playbooks and automations too, with the same roles as on the page, except the wipe,
  which an admin has to ask for by hand and a second one approves. Needs agent 2027.1, and the step in the allowlist of a host
  in managed mode.
  - The builder lists the backups, accounts, baselines and machines you can pick for these steps.
- **Baselines** (Deployments, Baselines tab): say which machines should have had a playbook. Vigil runs it once on each, new
  machines included. Add checks (files, services, packages, kernel and registry settings, accounts, the firewall) to notice when
  a machine drifts: Vigil then only tells you, or runs the playbook again, up to 1, 3 or 5 times before it stops and alerts. At most
  25 machines are fixed at once, never one that is in maintenance. Saving a baseline that fixes drift takes a two-factor code.
  Checks need agent 2027.1 (`baselines`), and `baseline_check` in the allowlist of a host in managed mode.
- **A playbook with auto-enroll on becomes a baseline** when you upgrade, with the same machines. Nothing starts to run because
  of it. `auto_enroll` in the playbook API keeps working for one more release.
- **Host page:** a host now opens on a page of its own instead of the panel at the side, with tabs for its overview,
  security and details, and buttons to its metrics, containers, deploys and sessions. A host has a link you can share.
  Links from Jackil open this page rather than Monitor.
- **Baselines without a playbook can fix drift too** (off by default): the agent puts back what the scheduled check finds
  changed. A host allows it in its own `agent.yml` (`allow_baseline_enforce: true`). The page lists each change with what was there before, and the file a rule replaced is kept on the host. Vigil
  never removes a folder this way, and disables an account rather than deleting it. A fix that fails raises a critical
  alert. Needs agent 2027.1 (`baselines_enforce`).
- **Vulnerabilities page:** sort and search both lists, by fix and by machine. Each fix has its own page: what is wrong, how it
  gets fixed, and every machine that needs it, to fix all at once or only the ones you pick. Each machine has a page with
  everything open on it.
- **Accounts page:** every local account on your machines: how many machines have it, where it is an admin, when it was last
  used, and the SSH keys that open it. The page points out accounts worth a look, such as one that is an admin on some
  machines only. Each account has its own page. Admins can turn accounts off or on, or delete them, on any number of
  machines with one two-factor code, or let Vigil change the password by itself. Turning one off also stops SSH key logins.
  Root and the admin account Vigil manages can't be changed there, and a machine always keeps an admin. Agents from 2027.1
  report their accounts once an hour.
- **SSH keys:** a key set (Credentials page) lets its public keys log in as one user on every Linux and macOS host with a tag.
  Vigil keeps its keys in a marked block of `authorized_keys`, leaves the user's own lines alone unless told otherwise,
  puts back a block that was edited, and takes the keys away when the set, the tag or the key goes. Every change needs an
  install admin and a two-factor code. Needs agent 2027.1 (`ssh_keys`), and `ssh_keys_apply` in the allowlist of a host in
  managed mode.
- **Site admins:** an admin of one site who is not an admin of another can no longer use admin actions on that other site's
  hosts and stacks.
- **Local admin passwords:** Vigil can look after the admin account of Windows and Linux machines: it sets the password,
  changes it on a schedule and keeps it. **Add an account** on the Credentials page asks which account (or creates one), on
  which machines (all, a site, tags or picked by hand), and whether each machine gets its own password or all share one. One
  machine is tried first; if that fails, no other is touched. An admin looks a password up with a two-factor code, and one
  that was seen is replaced within 8 hours unless you turn that off. A password the machine did not confirm is kept next to
  the last one that worked. Each machine allows it in its own `agent.yml` (`allow_local_admin: true`).
- **Live Containers page:** on a host whose agent offers it, containers appear, stop and change on the page as they do on
  the host, with CPU and memory every two seconds. Other hosts show the last check-in, and the page says which one it is
  showing and why. The list can be sorted, shown without its stacks, and filtered by state.
  - **Instant actions:** there, start, stop, restart, update, pause and kill happen at once instead of at the next check-in,
    for one container or for every one you tick. One authenticator code unlocks changes on that host for 15 minutes.
    High-risk changes, such as removing a container or a volume, are still tasks, with their code and one-minute hold.
  - **Tidy rows:** a container's buttons stay on one line; those that do not fit are under a three-dot menu.
  - **Remove permanently:** deletes a container and its unnamed volumes from the host and, once it is gone, its update
    history, rollback point and past images from Vigil. **Forget**, on the Updates tab, clears up after a container that
    went some other way, and a stack that is down can be deleted with its compose file, `.env` and every revision. Named
    volumes are never touched.
- **Disk health** (issue #102): agents read SMART state (through `smartctl`, if smartmontools is installed), Linux
  software RAID and Windows disks and storage pools about once an hour. The host page shows each disk, and Vigil raises
  a critical alert for a failing disk or a degraded array and a warning for lost sectors. A disk that can't be read says
  "unknown", never "healthy"; asking disks needs root, so on monitor-mode hosts they stay unknown. Sleeping disks are not
  woken. Needs agent 2027.1 (`storage_health`).
- **Warranty alerts and export** (issue #107, Business): an info alert 60 days before a host's warranty ends
  (`VIGIL_WARRANTY_ALERT_DAYS`), and every host's warranty as CSV, for admins, under Settings.
- **Warranty lookup from the vendor** (issue #107, Business): a host's warranty end date is filled weekly, or on demand
  from its lifecycle record, from Dell (TechDirect) or Lenovo once their keys are set in Settings. With no keys nothing is
  sent to any vendor. HP, Apple, Microsoft and Framework offer no API Vigil can use, so those hosts show `unsupported`;
  a date typed by hand is never overwritten.
- **Browse a host's files live** (issue #98): a read-only `files` session lists folders, shows file details and sends one
  file back through the same path. It uses the remote shell's permission and opt-in and refuses the same sensitive
  files. Needs agent 2027.1 (`file_browse`).
- **A macOS PKG for Jamf, Kandji and other MDMs** (issue #99). It reads the server and enrollment key from a file the
  MDM writes first; see `docs/mass-deployment.md`. Like the MSI, it is unsigned.
- **A Windows MSI** (issue #99) for Group Policy, Intune and SCCM, with the server address and an enrollment key as
  properties. It is under Settings → Distribution and is not signed. See `docs/mass-deployment.md`.
- Approving or rejecting a machine, or editing its tags, at the moment it checks in no longer gets undone by that
  check-in.

**Stack editor**
- Problems are marked on their line, with a list below the file that takes you there. It also says which `.env` variables
  nothing uses.
- Ctrl+F finds text in the compose file, Tab moves the picked lines in or out, and long files stay quick to type in.
- **Changes** compares the files with any saved revision side by side. For the `.env` it names what differs, never a
  value. **Go back to it…** saves that revision's compose file and `.env` as the next one.
- **Deployment** follows a deploy until it ends, with the state of each container.
- The `.env` variables sit under the compose file, at full width, and **Import .env file** fills them in from a file. A
  name already listed gets the file's value, the rest stay as they are, and nothing is stored until you save.

**Agent footprint** (issue #72)
- The Linux installer points the agent service's `TMPDIR` at a `0700` directory under the agent data dir, so the
  one-file build unpacks its bundle there instead of `/tmp` — which some hosts mount noexec, and which endpoint
  security tools watch. The installer creates the directory; **existing installs get the new `TMPDIR` only when
  reinstalled or updated by the installer**, because the agent never rewrites its own unit file. An agent running
  from an unpack folder it cannot write or execute logs one warning at start-up. Windows and macOS are unchanged.

**Upgrades**
- The oldest supported agent is now 2026.16.0. Older ones are marked and raise an alert, and keep working.
- Fresh installs run 16 squashed migrations in place of 154 for tasks, hosts, playbooks, vulnerabilities, automations
  and alerts. Existing installs upgrade as before. The replaced migration files stay in 2027.1 and are removed in
  2027.2, so upgrade to 2027.1 before 2027.2.

## 2026.17.0

The depth and polish release: no new product areas, but nine milestones that make what Vigil already does work for more
networks, at more scale, and more safely.

**Agentless monitoring**
- An agent whose own `agent.yml` says `poller: true` becomes a **poller** for its site. Unmanaged devices get **checks**
  (ping, TCP port, HTTP(S) with certificate expiry, DNS) that the poller runs, signed, from inside the network: an
  up/down dot, a latency chart, and an alert after two failures in a row that clears itself.
- **SNMP** v2c and v3 (SHA or SHA-256 authentication, AES-128 privacy) as a check kind: uptime, system name and any OIDs
  you label, plus the **interface table** with traffic graphs per interface. Communities and passwords are stored
  encrypted and handed only to the poller.
- **Discovery** on the Inventory page: a poller sweeps one private subnet and offers what answered, to add as devices.
- Polled devices appear on the **Topology** page with their state and a line to their poller, and on **status pages**
  beside hosts.
- **SSH config backup** (Business): a device check that logs in with a key Vigil makes, runs one command (`show
  running-config`, `cat /conf/config.xml`, `/export`) and keeps every changed configuration, encrypted, to view,
  download or compare. The device's host key is pinned on first sight.

**Alerting**
- New **notification channels**: Slack (with an Acknowledge button), Microsoft Teams, Discord, ntfy, Gotify, Pushover,
  email, and a ticket webhook with your own JSON body. Each channel shows whether its last message got through.
- **Maintenance windows**, one-off or weekly: their hosts raise no alerts and send no notifications, and status pages
  show the window to visitors.
- A host can **depend on** another (a switch, firewall or hypervisor): while the parent is offline, the hosts behind it
  stay quiet and the parent's alert is the one that goes out.
- Many hosts going offline at once arrive as **one grouped notice** instead of one message each.

**Sites** (Business)
- Sites are full tenants: every list, search, report and background job is scoped to the sites a user may see, site
  admins manage their own site, and company-wide module grants say who may use what.

**Agents**
- A self-update that fails to start **rolls back** to the previous build on Linux and macOS, and the outcome shows on
  the host and under Settings → Agent Binary as **fleet versions**.
- The Linux agent starts on glibc 2.34 again (RHEL and Rocky 9, Debian 12, Ubuntu 22.04 and newer). 2026.16 builds
  needed glibc 2.38.
- FreeBSD installs as an rc.d service. `vigil-agent measure` reports what the agent costs the host it runs on.

**Install and operations**
- `docker compose up` with no `.env` gives a working, secure instance: it generates every secret on first boot and keeps
  them.
- **Nightly backups**, optionally copied encrypted to any S3-compatible store, and a documented restore.
- Request ids on every log line, JSON logs, a Prometheus `/metrics` endpoint behind a token, and instance health on the
  About page.
- Long chart ranges read hourly and daily rollups with min-max bands, and a 30-day range: a 90-day chart loads in about
  115 ms. Measured at 5,000 and 10,000 hosts. Apache-licensed TimescaleDB is supported.

**The dashboard**
- Every list shows the same loading, empty and failed states; a failed load is never shown as an empty list, and offers
  Try again.
- **Dropdowns, calendars and clocks of our own**, the same as in Jackil. A long dropdown has a search, so choosing one
  of a thousand hosts takes a few letters.
- What you can do with **ticked rows** sits at the bottom right on every page that has them. In 2026.17, **Ack
  selected** on the Alerts page did not open its menu.
- **Your sites** (Business) is a page of its own, at the bottom of the sidebar: switch to one site, show several, or all.
- Pages use the width of a wide screen: settings forms put short fields side by side, search results sit in columns.
- Every string is ready for translation, and the page runs under a strict content security policy with no inline styles.
- `vigil`, a command line for hosts, alerts, tasks and deploys, and an OpenAPI schema that documents every endpoint.

## 2026.16.0

**Jackil integration** (every edition)
- Settings → Jackil Tickets mints **integration keys** (`vjk_`). Jackil uses one to read hosts, devices, tasks,
  playbooks, runs and automations, server to server, including a host's CPU, memory and open alerts for its link
  previews. A key sees what the admin who made it can see and is stored only as a hash.
- A key changes nothing in Vigil unless an admin ticks **Can change devices** on it. Then, if the admin who made the key
  is still an admin, Jackil can create, edit and delete unmanaged devices: Vigil keeps the only copy of every device,
  and Jackil moves its own device items into Vigil with their links.
- A host's page, the Monitor page and a run's details show **Related in Jackil**: the tickets, issues, pages and items
  that link to it.
- Dashboards can hold Jackil's widgets (open tickets, SLA, ticket volume, my issues and more), drawn the same way Jackil
  draws them.
- A new **report chart** widget puts a card from a saved report on a dashboard.
- An alert that clears and fires again notes its Jackil ticket and reopens it, at most once an hour.
- Jackil reads Vigil's signed licence and verifies it itself, so one SQSY Business licence covers both.

**Scoped API keys and webhooks** (Business)
- Settings → API & Webhooks mints **scoped API keys** (`vsk_`) for Vigil's API. A key acts as the admin who made it,
  limited to the sites you pick, and is read-only unless you choose read and write. Keys work on hosts, metrics, alerts,
  tasks, playbooks, software, policies, automations, reports and dashboards; never on accounts, settings, licences,
  keys, stacks or remote sessions. Jackil accepts one in place of an integration key, which is how you limit Jackil to
  some sites.
- **Webhooks** post signed JSON when an alert fires or clears, a task finishes, or a host is approved. Each request
  carries an `X-Vigil-Signature` header (an HMAC-SHA256 of the body with the webhook's secret), and the last 50
  deliveries are kept with their status.

**Devices**
- Unmanaged devices have a **serial**, a **warranty end**, an **owner** (a name or an email) and free-form **extra
  facts** (up to 50, such as Rack: B4), on the Inventory page and in the API.
- Editing or deleting a device is admin-only, as adding one already was. Before, any signed-in user could change or
  delete a device.

**Relays**
- A relay no longer forwards headers that ask a server to treat a request as another method, URL or host
  (`X-HTTP-Method-Override`, `X-Original-URL`, `X-Forwarded-Host` and similar), and never passes a cookie set by Vigil
  back to whoever called the relay.
- An agent's live-session socket path is checked with the same rules as every other agent path.
- The Add Host wizard lists a relay as soon as it is added in Settings, without reloading the page.
- Install commands point at your relay. Add Host never listed any relay, so every command, Windows and Linux, used the
  dashboard's address. It now lists them and starts on the first connected one; you can still pick the dashboard. The
  one-liners, copy buttons and downloads under Settings → Agent Binary use the relay too.

**Also**
- The paid edition is called **SQSY Business** everywhere Vigil shows it.
- An automation can allow high-risk steps: a box in its editor, a warning that they will run unattended, and a 2FA code
  to turn it on.
- Edit as YAML opens above the playbook and automation editors.
## 2026.15.1

**Stacks from Git**
- A deploy now rebuilds the stack's images from the new commit (`compose up --build`). Before, compose built an image
  only when none existed, so a new commit kept running the image from the first deploy.
- **Update** on a stack from Git fetches the branch's latest commit, rebuilds and redeploys it. Update on any other
  stack still pulls its images and brings up what changed.
- The host's agent must be 2026.15.1 or newer to rebuild; an older one still deploys, and Vigil says it kept the old
  image.

**Tasks**
- `docker_compose_up` and `stack_deploy` take `build: true`.

**Fixes since 2026.15.0**
- An automation that dispatches to no hosts says why: a high-risk step the automation doesn't allow, a target with no
  hosts, every host in monitor mode, or a playbook that can't be built.

## 2026.15.0

**Relays**
- A relay is a small container agents connect to instead of the dashboard. Run one in an office or on a VPS. The dashboard
  dials out to it, so the dashboard never needs a public address.
- If the dashboard is down, a relay keeps agents' check-ins and hands them over when it's back.
- Agents keep a list of fallback relays and move to the next one when their primary stops answering.
- Turn off the built-in relay and the dashboard refuses any agent that didn't come through a relay.
- Community: one relay (the built-in one or one remote). Business: seats + 2. Hosted relays are coming.

**Web shell, container shell and Web RDP**
- A **Connect** menu on every host: web shell, Web RDP (Windows, Linux with xrdp, and Mac Screen Sharing), the SSH command and the `.rdp` download.
- Container rows get a **Shell** button.
- Off until the host opts in, in its own `agent.yml`. Each session needs a fresh two-factor code or key tap and is logged.
- Business records the whole session.

**Two-factor sign-in for every account**
- A password alone no longer signs anyone in. The next step asks for a passkey or security key tap, or a six-digit code.
- An account with no second factor sets up TOTP on that step before the dashboard opens. Civil SSO sign-ins take the
  same step.
- Lost a phone or key? On the server, `python manage.py reset_2fa <username>` clears that user's factors; they set up
  a new code at their next sign-in.

**Agent profiles and Add Host**
- Add Host shows every agent setting before the install command exists: mode, allowed actions, relays and fallbacks,
  sessions, tags and intervals. The command carries a one-time token, so the agent installs already configured.
- Save those settings as an agent profile (Reimage → Agent profiles). An install profile can name one, so a rebuilt
  machine comes back the same way. Profiles apply at install and rebuild only.
- Settings → Relays: add, order and turn relays on and off, and get install commands that go through a relay.

**Also**
- Power and sleep task actions: sleep and display timeouts, hibernation, power plans, lid actions, sleep and hibernate now.
- Report charts name branches in words ("or if upgrade failed") instead of lane ids.
- Security keys and passkeys (YubiKey, Touch ID, Windows Hello, a phone) answer every confirmation prompt with one tap instead
  of a six-digit code. Add them under Settings → Shared Identity. They need the dashboard on HTTPS.
- macOS agents are Apple Silicon only. Intel Macs are no longer built or offered.

**Licensing**
- Business licenses renew by themselves. A license for a connected install runs about five weeks; there is nothing to
  paste at renewal. Air-gapped installs set `VIGIL_LICENSE_REFRESH=false` and paste a full-term license.
- A license belongs to the install that first refreshes it. Another install using a copy, even of the whole database,
  is refused.
- Release images verify licenses against their built-in key and ignore `VIGIL_LICENSE_PUBLIC_KEY`.
- The About page names who the license belongs to.
- Release images are signed with cosign (wiki: Deployment → Verify the image).

## 2026.14.6

- **Reports**, a page of their own: pick playbooks and automations, then lay out charts on a grid you drag and resize.
  There are seven chart types, an editor with a live preview, and CSV export.
- **Playbooks**: conditions with several rows (all of / any of), or-if branches, and go-to steps that converge
  branches or retry a step.
- New task actions: raise and resolve alerts, send a notification, and open, note and resolve Jackil tickets.
- Editor dialogs resize from a corner grip. Container logs read like a terminal.
- Inventory cells can be selected and copied. The topology map pans, zooms and fits.

## 2026.14.5

- **Topology**: a map of sites, tags, hosts, ports, firewalls, stacks and connections, from what agents report.
- **Playbook inputs**: declare them once, and fill them in from tasks, automations and rollouts.
- Task templates that teach, and template playbooks.
- The Store searches faster, shows sync errors, and can save an app as a task or a policy.

## 2026.14.3

- **The Store**: browse what your machines can install, and install it.
- Containers: images, volumes and networks per host, with remove and prune, plus a host picker and quick filters.
- Stack revisions can be named and pruned. An app can become an update policy.
- The sidebar can show page names.

## 2026.14.2

- **Search everything** from the sidebar or with Ctrl+K.
- Host tags are picked from a list, or created as you type.

## 2026.14.1

- **Git stacks**: create a compose stack from a Git repository; each revision records its commit.
- Rollouts can run several wave groups in parallel.
- The stack editor is a full-screen page.
- Sign-in sessions expire when idle and on a hard cap, with a warning two minutes before.
- One styled two-factor dialog everywhere.
- A security pass: per-host authorization helpers, approved-only agent auth, hashed agent tokens, and signed tasks bound to
  the agent and the time they were sent.

## 2026.14.0

- **Containers**: their own page. Start, stop, restart, read and follow logs, roll back to the previous image, pull from
  private registries. Works with Docker and Podman.
- **Compose stacks** managed by Vigil: an encrypted `.env`, every revision kept, adopt a running stack without
  recreating it.
- **Vulnerabilities, fix first**: a local copy of OSV, CISA KEV and EPSS; findings grouped by the fix that resolves them,
  with one button to deploy that fix; detection tasks; Anvil import.
- **Apps and policies**: an app inventory across every host; present, latest, pinned or absent policies applied in a
  maintenance window, with approvals; patch compliance against an SLA (the report is Business).
- Windows app install, upgrade and uninstall through winget, Chocolatey and the registry.
- New themes: Paper, River and Ink.

## 2026.12

- An audit-driven hardening release:
  - a strict Content Security Policy with no inline scripts;
  - verified agent binaries;
  - monitor-mode agents that run unprivileged;
  - installers that never ship a working credential;
  - a Windows agent that runs as a real service and updates itself safely.
- An uninstaller for every platform.
- Automation triggers with conditions (and, or, real operators). An alert can open a Jackil ticket.
- Change settings in the UI instead of editing `.env` and restarting.
- A dashboard keeps the size you gave it (2026.12.1).

## 2026.11

- **Widget dashboards**: arrange, resize and name cards from a catalog of widgets. Sharing is Business.
- Playbooks, wave groups as tags, and archiving tasks and playbooks.
- Watched processes, GPU readings and Windows update counts.
- Every per-host endpoint is scoped by site.
- A failed playbook stops auto-enrolling to that host (2026.11.3).

## 2026.10

- Fork a baseline or automation from the community catalog with everything it needs.
- The agent no longer leaks PyInstaller's library path into child processes (2026.10.1).

## 2026.9

- **Staged patch rollouts**: waves with a validation window and a halt-on-failure gate. Automations can dispatch wave by
  wave.
- Remediate-by dates from an editable policy and the CISA KEV catalog; host scores rise as findings go overdue.
- Windows Update actions, and reboots a logged-in user can defer.
- Tags become real records, with a tag picker on every tag field.
- Share baselines and automations through the community repo (2026.9.1).

## 2026.8

- `add_tag` and `remove_tag` task actions.
- The latest Django 5.2 LTS, logo images, and automation text and host filters.

## 2026.7

- **Firewall management**: read and edit ufw, firewalld and Windows Firewall. Vigil refuses any change that would lock you
  out.
- **Reprovisioning UI**: an image library you can pull into or upload an ISO to, and a rebuild ceremony.
- Trivy findings are deduplicated and wired to Suggest Fix.

## 2026.6

- **Reprovisioning**: rebuild a host unattended from Ubuntu, Debian or RHEL images, behind an explicit opt-in on the agent
  and a three-factor ceremony.
- Alerts are suppressed for hosts in a maintenance window.

## 2026.5

- **Per-site roles** and a customisable Operator (Business), with every list and object scoped to the sites you can see.
- Branding (Business), run history for baselines and automations, and a layout density toggle.
- Remote access over Cloudflare Tunnel, Tailscale or a reverse proxy, set with one variable.

## 2026.4

- **Licensing**: two tiers, Community and Business, verified offline. Sites, the audit log and Operator roles are
  Business.
- Civil sign-in (opt-in), shared across SQSY apps.
- Automations, per-use task inputs, and public status pages with uptime history.

## 2026.3

- Docker container inventory and image-update checks that don't use pull quota, with a one-click fix that recreates the
  container on the new image.
- Timed and permanent alert acknowledgements, with bulk actions.
- An inventory for network gear that doesn't run an agent, and an SSH command button.
- TimescaleDB storage policies, and a new eye mark.

## 2026.2

- Pluggable vulnerability scanners: Trivy and Greenbone.
- Conditional task steps (`when:`) and `target_tags`.
- Built-in task templates and an About page.
