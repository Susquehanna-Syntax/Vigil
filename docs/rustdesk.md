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

> **Status.** Today there is the relay service, its settings and the
> server's session API: a one-time id and password, the end user's consent
> and an audit row for every step, behind a 2FA code. The agent-side client
> with its consent prompt and the technician UI arrive in follow-up work, and
> until then no agent offers RustDesk, so the API refuses every host.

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
