# Agent privileges: what each mode runs as, and what it costs

The Vigil agent gives up privilege it does not need. A monitoring agent reads
`/proc` and performance counters; it does not need to be root or SYSTEM to do
that, and on most fleets the overwhelming majority of hosts are only ever
monitored. So **monitor mode runs unprivileged on both Linux and Windows**, and
the modes that execute tasks — which genuinely do need privilege — run
privileged and say so at install time.

Switching between them costs one line of config and a re-run of the installer.
No commands to learn, nothing to undo.

## What each mode runs as

| | Linux | Windows |
|---|---|---|
| **monitor** | `vigil-agent` (system user, `nologin`) | `NT SERVICE\vigil-agent` (virtual account) |
| **managed** | root | `LocalSystem` |
| **full_control** | root | `LocalSystem` |

On Linux, monitor mode additionally runs under systemd hardening:

```
User=vigil-agent
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
CapabilityBoundingSet=            # empty — no capabilities at all
ReadWritePaths=/var/lib/vigil-agent
```

Verified on a running agent rather than read off the unit file — `/proc/<pid>/status`
reports `Uid: 997 997 997 997` (no route back to root through any of the four),
`CapEff: 0000000000000000`, and `NoNewPrivs: 1`. The binary is root-owned `0755`,
so the agent cannot rewrite its own executable.

On Windows, `NT SERVICE\vigil-agent` is a **virtual account**: the Service
Control Manager creates and manages it, there is no password stored anywhere,
and it is scoped to this one service rather than shared across services the way
`LocalService` is. It is granted read on `agent.yml`, read+execute on the
install tree, and modify on its own data directory — nothing else.

## What monitor mode cannot do

This is the trade-off, stated plainly. Both of these are verified behaviours,
not predictions.

**Windows Update status is unavailable.** The Windows Update COM API refuses an
unprivileged service account:

```
com_error: (-2147352567, 'Exception occurred.',
            (0, None, None, None, 0, -2147024891), None)
                                   ^^^^^^^^^^^^ E_ACCESSDENIED
```

So `windows_updates` stays empty on a monitor-mode Windows host. The agent
reports *no summary* rather than zero — being told "0 updates pending" by a
machine that could not look is worse than being told nothing — and logs the
reason once per start rather than a traceback every cycle. Ordinary metrics are
unaffected.

**Security posture degrades section by section without elevation.** The hourly
posture probe reports antivirus state, disk encryption and local
administrators as three independent sections. `Get-BitLockerVolume` requires
elevation, and reading the local Administrators group membership can fail the
same way on hardened hosts; a monitor-mode Windows host may therefore show
Defender state while its encryption or admin section reads "not reported".
A managed or full_control host runs as `LocalSystem` and answers all three.
No posture probe reads a recovery key at any privilege level: the BitLocker
query selects only `MountPoint`, `EncryptionMethod` and `ProtectionStatus`.

**Disk health needs root.** `smartctl` (from smartmontools, which the agent
uses if it is installed and never installs) can only ask a disk as root, so a
monitor-mode host shows its disks as "unknown". That raises no alert. RAID state
from `/proc/mdstat` works in every mode, and so do Windows' own disk states.

**Reprovision cannot stage.** `ProtectSystem=strict` makes `/boot` read-only
*even for root*, so a rebuild fails at the staging step:

```
[Errno 30] Read-only file system: '/boot/vigil-reprovision'
```

Reprovision also requires `allow_reprovision: true`, which is deliberately not
an allowlist entry — see below.

**Task execution generally.** Monitor mode executes nothing at all, by design.
That is the whole point of it.

## Containers (Docker and Podman)

Vigil talks to the container engine's own API over its Unix socket — never
through the `docker` group, which is root by another name.

- **managed / full_control** run as root and open the engine socket directly:
  `/var/run/docker.sock`, rootful Podman's `/run/podman/podman.sock`, or each
  user's rootless Podman socket under `/run/user/<uid>/podman/`. A rootless
  socket's containers are acted on through that user's engine, never root's.
- **monitor** runs unprivileged and cannot open the engine socket. When the
  installer finds an engine it adds `vigil-engine-proxy.service`: the same
  binary run as root with `--engine-proxy`, listening on
  `/run/vigil/engine-ro.sock` (mode `0600`, owned by `vigil-agent`). It
  forwards a GET of the container list, one container's inspect, a single
  (non-streaming) stats sample, logs without `follow`, the image list, and
  the engine's ping and version — nothing else. Every POST and DELETE, exec,
  archive, volume and network call is answered `403` and never reaches the
  engine.

Every container action is a signed task like any other; no UI path hands
anyone the socket.

## Log shipping (2027.1 logs.2)

The agent can read this host's logs and ship the lines the dashboard's rules
select, so they land in Vigil's unified log screen. It is a read path only: the
agent opens logs, never edits or removes them, and a background thread does the
shipping, so a slow or unreachable server never delays a check-in. While it is
away nothing is read: the lines wait in the logs themselves.

What it may read:

- **journald** through `journalctl`, as root in managed/full_control. Monitor
  mode runs unprivileged and sees only what its own journal access already
  allows.
- **files under `/var/log`** that a rule names, or the system's own (`syslog`,
  `messages`, `auth.log` and the like) when a rule asks for all of this source.
  A symlink anywhere below `/var/log` is refused, and the file is checked again
  once it is open, so a link planted there cannot turn log shipping into a read
  of `/etc/shadow`. Rotated and compressed copies are not read.
- **the Windows Event Log**: the Application and System channels. The **Security**
  channel is held to a higher bar and is read only when this host's `agent.yml`
  says `allow_security_log: true` — never inferred, and never widened by
  anything the server sends.
- **container logs** through `docker logs` — a single non-streaming read, never
  `--follow` — so through the same engine-socket rules as Containers above.

Which lines ship, at what severity, and how many a minute are the server's rules
to decide; the agent applies those filters and the per-minute cap before a single
line leaves the host. The whole path sits behind the `log_ship` kill switch in
`agent.yml` (on by default): set it `false` and the agent stops advertising the
feature and reads nothing at all.

**Live logs.** An administrator, or an operator with `logs:tail`, can also follow one of these logs in the
dashboard as it is written. It reads the same files and channels under the same
rules and the same `log_ship` switch, but is not limited to what a ship rule
selects. Nothing is stored, and it ends after 30 minutes.

## Remote control with RustDesk (2027.1)

Off unless `agent.yml` has `remote_rustdesk: {enabled: true}`, and never in monitor
mode. The agent downloads a pinned RustDesk client into a folder only administrators
can write, and only when `install: true` is set as well.

The agent does not look at the screen itself. It starts a small program as the person
signed in at the screen, with that person's rights: through `systemd-run` on Linux,
their own logon token on Windows, and `launchctl asuser` on macOS. That program asks
for their consent and runs RustDesk only after a yes. Nothing keeps running after the
session. See [rustdesk.md](rustdesk.md).

## Backing up and restoring stack volumes (2027.1)

Off unless `agent.yml` says `allow_volume_backup: true`, and separately
`allow_volume_restore: true`. Neither comes with `full_control` or the allowlist, and
neither works in monitor mode.

A backup reads all of a stack's data and sends it off this host, encrypted. The agent
reads and writes volumes through a small container that has no network, only the rights
`tar` needs, and an image pinned by digest. A policy can stop the stack while its files
are read, and can run one command inside one of the stack's own services before and
after. See [backups.md](backups.md).

## Backing up and restoring folders (2027.1)

Off unless `agent.yml` says `allow_folder_backup: true`, and separately
`allow_folder_restore: true`, with the same rules as for volumes.

An admin in Vigil can then have any folder of this host copied, as root or SYSTEM, encrypted, to
a storage place set up in Vigil. Only the agent's own data folder and `agent.yml` are left out. A restore makes a
new folder and never writes over one that exists. It is refused where another account could change
the path, unless `file_actions_allow_user_dirs: true`.

## Native backup status (2027.1)

`backup_watch` is an agent-local, read-only list for Windows Server Backup and
restic heartbeat reports. It does not execute backup or restore tasks and does
not change the agent mode. The agent reads the last run and POSTs it to the
job's report endpoint; the server decides whether the run is late.

Windows Server Backup must be installed for `windows_server_backup` entries. If
it is absent, the agent reports nothing. Restic entries need the `restic`
executable, access to the configured repository, and read access to an absolute
`password_file`. The agent supplies that file through `RESTIC_PASSWORD_FILE`;
it never places the password in argv. Job tokens belong in `agent.yml` (mode
0600 on Linux), and the installer must not echo them to logs. See
`agent/config.example.yml` for the entry shape and reporting interval.

## Switching modes

Edit `mode:` in `agent.yml`, then **re-run the installer**:

```bash
# Linux / macOS
curl -fsSL https://vigil.example.com/agent/install.sh | sudo bash
```

```powershell
# Windows
irm https://vigil.example.com/agent/install.ps1 | iex
```

The installer reads the mode out of the existing `agent.yml` and regenerates
the service definition to match. It does not overwrite your config or your
token.

### Do not hand-edit the unit file

The agent warns when the mode needs privilege and the process does not have it.
That warning used to advise removing the `User=` line from the systemd unit,
which **is not sufficient** — the monitor-mode unit also carries
`ProtectSystem=strict`, and under that `/boot` and `/etc` stay read-only for
root:

```
# systemd-run --property=ProtectSystem=strict /bin/sh -c 'id -u; mkdir -p /boot/x'
0
mkdir: Read-only file system
# systemd-run /bin/sh -c 'mkdir -p /boot/x'      # control
WRITE_OK
```

An operator following that advice got a root agent that still could not do the
work, failing one task at a time with the cause two files away. Re-running the
installer is the complete fix and the only one worth documenting.

## The mode is the agent's, not the server's

`CLAUDE.md` states it as a rule: *the agent's mode is authoritative — a
compromised server cannot escalate an agent's permissions.* In practice the
server re-reads the mode from the agent on every check-in, so an edit made only
in the server's database survives at most one interval and grants nothing.

Verified against a live agent by simulating a compromised server — setting
`Host.mode` to `full_control` in the database while `agent.yml` still said
`monitor`:

```
DB now: full_control
  t+5s   DB mode = full_control
  t+10s  DB mode = full_control
  t+15s  DB mode = full_control
  t+20s  DB mode = monitor        <- the agent's next check-in overwrote it
```

A host can therefore misrepresent itself to the server, but it cannot be made
to execute anything its own config does not permit.

## Inline scripts and hash approval

Tasks can carry an inline script body (an `execute_script` action with a
`shell:` and a `script:` block) instead of a path on disk. Which of those run
depends on the host's mode, in the same way everything else does:

- `full_control` runs any inline body. There is nothing to approve.
- `managed` runs one only if its exact hash is in `allowed_script_hashes` in
  `agent.yml`. The agent computes the hash of the body it received and looks it
  up; a refusal names the hash it wanted.
- `monitor` never runs scripts, same as never running anything else.

The hash covers the `shell:` as well as the body: the same text run by two
shells can take two different paths, so an approval binds both. A body-only
hash (the form approved before 2027.1, and the only form 2026.x agents check)
still runs on a 2027.1 agent under any shell, but the agent logs a deprecation
warning naming the shell-bound hash to approve instead. A future release will
refuse body-only hashes. The task editor shows both hashes while mixed agent
versions are in service.

**Any edit to the script or its `shell:` changes the hash**, and the new hash
must be approved on each managed host before the edited script runs there. This
is deliberate, not a friction: the approval is per-contents, so approving a
script is a decision about *that* script, and editing it is a new decision.
Approving once does not buy you "allow this task's script forever."

To approve one:

```bash
# copy the "Agents 2027.1+" hash shown in the task editor (it is shell-bound)
sudo vigil-agent allow-script --hash sha256:<hex>

# or let it hash the file for you, naming the shell the task runs it with
sudo vigil-agent allow-script --shell bash path/to/script.sh
```

either of which writes to `agent.yml`:

```yaml
allowed_script_hashes:
  - sha256:<64 hex>
```

To compute the hash by hand, prefix the normalised body with `shell:<shell>`
and a newline, then hash that: `printf 'shell:bash\n' | cat - script.sh |
sha256sum` (Linux/macOS), or `(Get-FileHash -Algorithm SHA256 .\script.ps1).Hash.ToLower()`
(Windows) for the body alone. Prefix the result with `sha256:`. The file must
use LF line endings and end with exactly one newline — that is how Vigil
normalises the body before hashing, and it is the most common cause of "the
hash I computed is not the one the agent wanted". `vigil-agent allow-script`
does this for you; that is why it is the recommended path. Without `--shell` it
approves the deprecated body-only hash.

There is no setting that says "allow inline scripts". An inline script *is*
`run_command` with the command text coming from the server instead of a file;
allowing arbitrary bodies on a `managed` host is exactly what `full_control`
is, and `full_control` is how you opt into that.

## Reprovision is gated separately

The three destructive reprovision actions (`reprovision_stage`,
`reprovision_commit`, `reprovision_cleanup`) are **not allowlistable**. Naming
one in `allowlist:` draws an "ignoring unknown action" warning rather than
silently appearing to work. They are granted only by:

```yaml
allow_reprovision: true
mode: managed          # or full_control — never monitor
```

Both are required, and `allow_reprovision` must be an unquoted `true`. A quoted
`"true"` is a string rather than a boolean, so the agent leaves reprovisioning
off and logs a warning.
`reprovision_preflight` is read-only and is a normal allowlist entry.

## Code signing on Windows

The Windows agent is **not signed**. It runs, and Defender does not currently
flag it — scanned clean on Windows 11 with real-time protection on, engine
1.1.26080.3 — but that is a fact about today rather than a guarantee:

- **SmartScreen** warns on an unsigned executable downloaded interactively.
  The documented `irm … | iex` path is not affected, because nothing is
  written to disk with a Mark of the Web, but anyone who downloads the agent
  through a browser will see it.
- **WDAC and AppLocker** policies commonly refuse unsigned executables
  outright. In an environment that enforces one, the agent cannot be installed
  at all.
- **PyInstaller output is a routine false positive.** A signature is what
  stops a future definition update turning into a fleet-wide outage.

CI is ready for a certificate: set the repository secrets

```
WINDOWS_CERT_PFX_BASE64    # base64 of the .pfx
WINDOWS_CERT_PASSWORD
```

and the build signs with SHA-256 and an RFC 3161 timestamp, then verifies the
signature rather than trusting signtool's exit code. Without the secrets the
step logs a notice and the build continues unsigned, so forks and pre-certificate
builds still work.

Signing runs **before** the zip is created, so the published SHA-256 — the one
`install.ps1` verifies — covers the signed binary.
