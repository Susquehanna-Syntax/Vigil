# RustDesk relay — optional attended remote control (off by default)

Vigil's Web RDP reaches a Windows host through its RDP host and needs its
credentials. RustDesk instead mirrors **the console session — the screen the
logged-in user is actually looking at** — with a consent prompt, and works on
Windows Home, Linux and macOS without any RDP host configured
(GitHub issue #97).

The component is **OPTIONAL and off by default**. Vigil ships the RustDesk
ID and relay server (`hbbs` + `hbbr`) as a container next to Vigil, behind a
compose profile. A default install starts nothing new and tells agents
nothing about RustDesk.

> **Status.** The relay, the server's session API and the agent's side are
> here: a one-time id and password, the question to the person at the screen, and
> an audit row for every step, behind a 2FA code. The technician's screen in the
> dashboard follows; until then sessions are started through the API.

## Enable it

1. Start the relay container. It only exists under the `rustdesk` profile:

   ```bash
   docker compose --profile rustdesk up -d
   ```

2. Read the server's key pair. On first start `hbbs` generates an
   `id_ed25519` key pair into the `rustdesk-data` volume and prints the
   public half to its log:

   ```bash
   docker compose --profile rustdesk logs rustdesk-server | grep "pubkey"
   ```

   The container runs with `ENCRYPTED_ONLY=1`, so a client without this
   key is refused: the relay is not open to anyone who can reach its ports.

   Keep that volume. The public key is what every client is configured with;
   a recreated container with a new key invalidates the old one.

3. Publish its ports. The shipped `docker-compose.yml` deliberately
   publishes nothing — a service that opens desktop pipes should be a
   decision, not a default. Add an override file when agents must dial in
   from outside the Docker network:

   ```yaml
   # docker-compose.override.yml (or your own -f file)
   services:
     rustdesk-server:
       ports:
         - "21115:21115"
         - "21116:21116"
         - "21116:21116/udp"
         - "21117:21117"
         - "21118:21118"
         - "21119:21119"
   ```

   | Port | Protocol | What it is |
   |---|---|---|
   | 21115 | TCP | NAT type test |
   | 21116 | TCP | ID registration and heartbeat |
   | 21116 | UDP | hole-punch coordination — a direct connection fails without it |
   | 21117 | TCP | the relay itself: desktop bytes when no direct route exists |
   | 21118 / 21119 | TCP | Web clients only; leave unpublished if you have none |

   Open the same ports in your firewall or tunnel ACLs — and expect 21116 to
   need its UDP half, which plain HTTP tunnels do not carry.

4. Point Vigil at it, under **Settings → Remote control (RustDesk)**:

   | Setting | Value |
   |---|---|
   | `RUSTDESK_ENABLED` | On — while it is off, no RustDesk endpoint or agent instruction is offered, whatever else is filled in |
   | `RUSTDESK_RELAY_HOST` | The public hostname or address agents dial, e.g. `rustdesk.example.com`. Not the container name — this is the address each agent reaches from where it sits. |
   | `RUSTDESK_RELAY_KEY` | The public key from step 2. |

   Both values are read at call time, so editing them on the settings page
   takes effect without a restart. Setting `RUSTDESK_ENABLED`,
   `RUSTDESK_RELAY_HOST` or `RUSTDESK_RELAY_KEY` in `.env` wins over the
   page, as everywhere in the settings registry.

## The relay key is public material — and still configuration

`RUSTDESK_RELAY_KEY` is the *public* half of the pair: every RustDesk client
receives it to verify the relay it dials, and seeing it leaks nothing. It is
registered as a `SECRET` setting anyway — encrypted at rest, never returned
by the API — because it is the pin every client trusts: an unmonitored,
editable value drifting in the API surface is how a relay ends up pointing
somewhere else. Treat it as configuration you keep, not as output. The
private half never leaves the volume and Vigil never reads it.

## What a default install runs

Nothing. The service sits behind `profiles: ["rustdesk"]`, publishes no
ports, and `RUSTDESK_ENABLED` is false — so `docker compose up -d` starts no
relay, and agents are told no RustDesk exists. RustDesk binaries are not
shipped inside any Vigil image.

## Allow it on a host

The server cannot turn this on for a host. Each host's own `agent.yml` does:

```yaml
remote_rustdesk:
  enabled: true     # offer remote control of this screen
  install: true     # let the agent download the RustDesk client itself
```

Restart the agent afterwards. Both must be a real `true`. A host in monitor mode
never offers it, and neither does an agent that has no signing key on file, because
the one-time password is encrypted to that key.

The agent downloads RustDesk 1.5.5 from the project's GitHub releases on the first
session and compares it with a checksum built into the agent. For hosts without
internet access, name your own copy, or leave `install` off and put the file there
yourself (the agent names it after the first 16 characters of the checksum):

```yaml
remote_rustdesk:
  enabled: true
  install: true
  client_url: https://files.example.com/rustdesk-1.5.5-x86_64.AppImage
  client_sha256: <its SHA-256>
```

| System | Where the client is kept | What it needs |
|---|---|---|
| Linux | `/opt/vigil-rustdesk` | systemd, a desktop session, and `zenity` or `kdialog` for the question |
| Windows | `C:\Program Files\VigilRustDesk` | nothing more |
| macOS | `/Library/Application Support/VigilRustDesk` | *Screen Recording* and *Accessibility* allowed for RustDesk in System Settings, by hand or by MDM |

## What happens in a session

1. The technician asks for a session with a 2FA code, and gets the id and password.
2. The agent asks the person at the screen, naming the technician. The answer is no
   unless they press **Allow** within 60 seconds. If nobody is signed in, or the
   screen is locked, the session fails or is refused.
3. Only then does RustDesk start, as that person and without the agent's rights. The
   technician connects with the id and password.
4. A notice stays on the screen. Closing it ends the session.
5. The session also ends when the technician has been gone for a minute, when either
   side ends it in Vigil, when the host is revoked, when agent and server cannot
   reach each other for a minute, and after 8 hours. RustDesk is stopped and its
   settings, password included, are deleted.

RustDesk is never installed as a service, so there is nothing to connect to between
sessions. A computer that already runs RustDesk of its own is left alone: the session
fails and says why.

The technician can see and use the screen. File transfer, tunnels, the terminal, the
camera and remote restart are switched off; use Vigil's own for those, which are
audited.
