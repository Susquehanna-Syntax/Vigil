# vigil-relay

The relay container (`susquehannasyntax/vigil-relay`). Agents point their
`server_url` at the relay and call the same paths they call on Vigil; the relay
holds no data and reaches the dashboard only over an **outbound** WebSocket
*uplink* that the dashboard's `vigil-link` process dials (`/relay/uplink`,
QA-54). Each agent request is pushed down that uplink as a JSON frame and the
dashboard's answer comes back. The dashboard needs no inbound port.

The relay answers `GET /api/v1/health/` itself, forwards only the agent paths it
allowlists (everything else is 404 — the dashboard UI is never reachable here),
and buffers offline `POST /api/v1/checkin` on disk until the uplink returns. It
never stores or logs request bodies or `Authorization` headers.

## Environment

| Variable | Meaning |
| --- | --- |
| `RELAY_TENANTS` | JSON object of `slug -> sha256(key)`, for multi-tenant hosting |
| `RELAY_KEY_SHA256` | single tenant, stored as `{"default": <sha256(key)>}` |
| `RELAY_PORT` | listen port (default `8443`) |
| `RELAY_QUEUE_DIR` | offline buffer directory (default `/var/lib/vigil-relay/queue`) |
| `RELAY_TLS_CERT` / `RELAY_TLS_KEY` | serve TLS itself; otherwise plain HTTP behind a proxy. With an OpenSSL ≥ 3.5 in the image the hybrid `X25519MLKEM768` key exchange is preferred first (docs/REMOTE-ACCESS.md); with an older one the build's default groups are kept and nothing fails |
| `RELAY_TRUST_PROXY` | take the client IP from the last `X-Forwarded-For` entry, the one your proxy appended |
| `RELAY_LINK_MAX_MSG` | largest frame the dashboard link may send, in bytes (default 128 MiB: an agent binary has to fit, base64-encoded) |
| `RELAY_REQUEST_TIMEOUT` | seconds to wait for Vigil to answer a forwarded request (default `60`) |
| `RELAY_MAX_REQUESTS` | ordinary agent requests in flight at once, and separately bodies still being read (default `2000`) |
| `RELAY_MAX_PER_IP` | share of each of those one address (one IPv6 /64) may hold (default `256`); an address may hold four times this many wake polls and live sessions, and never more than a quarter of any budget. Raise it for a site with more agents behind one NAT address |
| `RELAY_MAX_POLLS` | wake long-polls held at once, one per agent with remote sessions (default `4000`) |
| `RELAY_MAX_PIPES` | live remote sessions at once (default `512`) |
| `RELAY_BODY_TIMEOUT` | seconds a client has to finish sending a request body (default `30`) |

With several tenants an agent's URL is `https://relay.example/t/<slug>/api/v1/checkin`;
the relay strips `/t/<slug>`. The key itself never crosses the wire — the link
authenticates with `Authorization: Bearer <key>` and the relay compares its
`sha256` against the configured hash.

## Compose

```yaml
services:
  relay:
    image: susquehannasyntax/vigil-relay:2026.16.0
    restart: unless-stopped
    ports: ["8443:8443"]
    environment:
      RELAY_KEY_SHA256: "<sha256 of the relay key shown in the Vigil dashboard>"
      RELAY_TLS_CERT: /etc/tls/relay.crt
      RELAY_TLS_KEY: /etc/tls/relay.key
    volumes:
      - relay-queue:/var/lib/vigil-relay
volumes:
  relay-queue: {}
```

### Capacity

The health check (`/api/v1/health/`) and the dashboard's link hold no slot, so
they answer even when the relay is full. Every other request needs a slot from
one of the budgets above and is refused with `503 relay busy` when there is none,
instead of waiting. Check-ins, wake polls and live sessions draw on separate
budgets, so long-held polls and sessions never crowd out check-ins.
