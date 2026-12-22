# Containers

The Containers page shows the containers, stacks, images, volumes and networks of one host.

## Live, or as last reported

A host with agent 2027.1 and a running container engine is **live**: the page changes the moment
something changes on the host. The label at the top right says so. Otherwise the page shows what
the host reported at its last check-in, and the label says why.

| | Live | As last reported |
|---|---|---|
| Start, stop, restart, update | At once | As a task, at the host's next check-in |
| Pause, kill | Yes | No |
| Several containers at a time | Yes | No |
| Open one container (settings, network, usage) | Yes | No |

To keep a host from being live, put this in its `agent.yml` and restart the agent:

```yaml
allow_live_docker: false
```

## Who can do what

| Action | Who | 2FA code |
|---|---|---|
| Look at containers, images, volumes, networks | Anyone who can see the host | No |
| Start, stop, restart, update, pause, kill, pull, remove an image or network, prune | Anyone who may run tasks on the host | Once, for 15 minutes on that host |
| Read logs on the live page | Admins of the host | The same 15 minutes |
| Show environment values | Admins of the host | Every time |
| Remove a container or a volume, prune volumes | Anyone who may run tasks on the host | Every time, as a task that waits a minute first |

[Roles and permissions](rbac.md) says who may run tasks. The host has a say too. In monitor mode it refuses every change, and its allowlist of actions
applies to the live page as it does to tasks. Changes, log reads and shown values are written to
the audit log.

## Environment values

Values are hidden, because passwords are often among them. The host itself hides them, so they do
not reach your browser until you ask. **Show values** on the Environment tab asks for a code. They
are gone again when you leave the container.

## Freeing space

**Prune…** first lists what would go and how much space that frees. Nothing is removed until you
confirm. Volumes hold data, so pruning those is a task of its own.

## Keyboard shortcuts

Press `?` on the page to see them. They work while no dialog is open and you are not typing.

| Key | What it does |
|---|---|
| `j`, `k` | Next and previous container |
| `Enter` | Open it (on a live host) |
| `x` | Tick or untick it |
| `l` | Read its log |
| `r` | Restart it, after a question |
| `/` | Go to the filter |

In the stack editor:

| Key | What it does |
|---|---|
| `Ctrl`+`S` | Save |
| `Ctrl`+`F` | Find; then `Enter` for the next match and `Shift`+`Enter` for the one before |
| `Tab`, `Shift`+`Tab` | Indent, or the other way |
| `Escape` | Leave the text, so that `Tab` moves on; again to close the editor |

On a Mac, use `Cmd` instead of `Ctrl`.
