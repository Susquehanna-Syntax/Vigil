# What the agent costs a host

Measured by the agent itself: `vigil-agent measure` runs the same local collection a check-in runs, and a software
inventory scan, and reports what they cost. It reads no config and sends nothing, so it is safe to run on any host,
installed or not. The release build runs it on every platform and prints the row in the run's summary; this page
keeps the table.

```
sudo vigil-agent measure            # a readable report
vigil-agent measure --row           # one row for the table below
vigil-agent measure --json
```

| Platform | Build | Installed | Start-up | Memory at rest | Check-in CPU | Check-in wall | Software scan | Scan peak memory | Agent peak | Children peak |
|---|---|---|---|---|---|---|---|---|---|---|
| Linux 6.12 x86_64 (Debian 13, 2026.16.0 + M8) | binary | 14.8 MB | 0.50 s | 42.9 MB | 40 ms | 102 ms | 1.0 s | 506.7 MB | - | - |
| Linux 6.12 x86_64 (Debian 13, 2026.16.0 + M8) | source | - | 0.35 s | 36.8 MB | 30 ms | 98 ms | 1.0 s | 519.2 MB | - | - |
| Linux 6.12 x86_64 (Debian 13, 2026.16.0) | binary | 14.8 MB | 0.50 s | 42.8 MB | 30 ms | 1100 ms | 1.0 s | 515.6 MB | - | - |

The other platforms' rows come from the release build's "Measure the binary" step (macOS arm64, Windows amd64, Linux
arm64) and are added here as each release is cut.

## What the columns mean

- **Installed**: the one file, or the whole folder on Windows. A one-file build also unpacks itself into a temporary
  folder at each start (27.9 MB on Linux); the readable report shows that figure.
- **Start-up**: from launch to the first collection, the unpacking included.
- **Memory at rest**: the agent's resident memory after a check-in's collection has run. This is what it holds
  between check-ins.
- **Check-in CPU / wall**: one ordinary check-in's local collection (metrics, top processes, containers, reboot
  flag, network map), the median of five. The network round trip is not in it.
- **Software scan**: the installed-software inventory, which runs every 6 hours by default
  (`software_interval`). Its memory is mostly the package managers it asks; the peak counts them.
- **Disk health** has no column: it runs every hour by default (`storage_health_interval`, 300 to 86400 seconds), asks
  each disk once through `smartctl`, and gives up after about a minute. A sleeping disk is not woken.
- **Agent peak / Children peak**: the scan peak split between the agent process alone and its descendants, each
  the highest sample during the scan (`software_scan.self_peak_rss_bytes` and `.children_peak_rss_bytes`). The
  split came with 72.1, so older rows show "-" and their peaks are the tree total, as before.

## Where the scan peak goes

The peak above counts the agent and every child it runs, which left "506-519 MB" reading as if the agent held it.
The command now reports the parts separately. Measured on this host (Linux 7.3.4+deb13-amd64 x86_64, from source,
unprivileged — the scan needs no root, and sudo was not available for the non-interactive run):

| Software scan | Scan peak memory | Agent peak | Children peak |
|---|---|---|---|
| 1.1 s | 529.4 MB | 40.7 MB | 489.6 MB |

**Decision rule for phase 72.2:** if the agent alone (`self_peak_rss_bytes`) peaks above 100 MB, phase 72.2 item 6
applies; otherwise it is dropped. Measured here at 40.7 MB, well under the line: item 6 is dropped, and the scan's
peak is the package managers', not the agent's.

## Unpacking where the host allows it (72.2)

The one-file build unpacks its ~28 MB bundle into `$TMPDIR` — `/tmp` by default — at every start, which fails
outright where `/tmp` is mounted noexec and trips endpoint security tools that watch that folder. The Linux
installer now writes `Environment=TMPDIR=/var/lib/vigil-agent/tmp` into the service unit and creates that
directory mode 0700, owned by the account the service runs as (root for managed and full-control agents), before installing it; PyInstaller 6.22 (the pinned build) honours `TMPDIR` on Linux. The agent
never cleans the directory up and never rewrites its own unit file; PyInstaller removes its own `_MEI*` folders on
exit. An agent that is running from an unpack folder it cannot write or execute (including one on a noexec mount) logs one warning at start-up
naming the folder. Existing installs get the new `TMPDIR` only when reinstalled or updated by the installer.
Windows and macOS are out of scope here: the noexec-`/tmp` problem being solved belongs to the Linux deployment,
and neither installer was touched.

The conditional streaming parse (phase 72.2 item 3) **was not needed**: the agent's own peak measured 40.7 MB, at
or under the 100 MB line, so `software._run` still collects package-manager output the way it always has and the
parsers are unchanged.

## What measuring found

Two things, both fixed in the same change that added the command:

1. **A check-in waited a second to sample CPU.** `psutil.cpu_percent(interval=1)` blocked every check-in for one
   second, and the "total" figure beside it was measured over a different window. Both are now the average since the
   previous check-in: a burst between two check-ins is in the number instead of missed, and the collection takes
   about 100 ms instead of 1,100 ms. Only an agent's first reading still takes the one-second sample.
2. **`flatpak remote-ls --updates` uses about 500 MB for a moment.** Flatpak loads a whole remote's index to answer,
   and has no lighter way to ask. The agent now skips that lookup when no flatpak app is installed, and when the
   host has less than 1 GB of memory available (the scan then says so, and the installed list is still reported).
   Hosts without flatpak are unaffected: on those the scan's peak is the package manager's own (about 70 MB for
   `apt list --upgradable`).

## Nuitka instead of PyInstaller: tried, not adopted

The sprint plan asked for a trial of Nuitka (which compiles the agent to C) as a replacement for PyInstaller, to be
kept only if these numbers improved. Built on the same machine from the same source (Nuitka 2.x, `--onefile`, with
zstandard compression), measured with the same command:

| Linux x86_64 | Installed | Unpacked | Memory at rest | Check-in CPU | Start to finished report |
|---|---|---|---|---|---|
| PyInstaller 6.22 | 14.8 MB | 27.9 MB | 42.9 MB | 30-40 ms | 7.0 s |
| Nuitka | 14.3 MB | 50 MB | 57.2 MB | 30 ms | 7.0 s |

Nuitka's file is 0.5 MB smaller and nothing else is better: it holds 14 MB more memory at rest, which is the number a
host pays all day, and unpacks to nearly twice the size. The agent's time goes to psutil, the container engine and
the package managers, none of which compiling Python changes. PyInstaller stays. If antivirus false positives on the
Windows build become the problem signing does not solve, that is the reason to try Nuitka again, on Windows only.
