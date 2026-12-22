# Remote access — checking in from outside the LAN

Vigil agents are **outbound-only**: they open HTTPS connections *to* the server
and never listen for inbound traffic. So making Vigil work away from home is
entirely about exposing the **server** at an address reachable from wherever the
agents (and your browser) are — a public hostname or a VPN/overlay address. The
agent and dashboard don't change; you point them at the new URL.

Set one variable:

```dotenv
VIGIL_PUBLIC_URL=https://vigil.example.com
```

Its host is added to `ALLOWED_HOSTS` and its origin to `CSRF_TRUSTED_ORIGINS`. An
`https://` URL also says that a proxy or tunnel ends TLS in front of Vigil, which
turns on `VIGIL_TLS_MODE=proxy`. With an `http://` URL, or none, the mode is `off`.
You can also set the mode yourself.

| Variable | `off` | `proxy` | What it does |
|---|---|---|---|
| `VIGIL_TRUST_PROXY` | `false` | `true` | Believe `X-Forwarded-Proto` and `X-Forwarded-Host` |
| `VIGIL_SECURE_COOKIES` | `false` | `true` | Browsers send the sign-in cookie over HTTPS only |
| `VIGIL_SSL_REDIRECT` | `false` | `true` | Redirect `http://` to `https://` |
| `VIGIL_HSTS_SECONDS` | `0` | `86400` | How long browsers refuse plain HTTP to this host |
| `VIGIL_HSTS_INCLUDE_SUBDOMAINS` | `false` | `false` | Extend that to every subdomain |
| `VIGIL_HSTS_PRELOAD` | `false` | `false` | Allow browsers to preload it |

A variable you set yourself wins over the mode.

- **Sign in at the public address.** Secure cookies are not sent over plain HTTP, so
  signing in at `http://<LAN address>:9200` stops working. To keep it, set
  `VIGIL_SECURE_COOKIES=false`.
- **Agents may stay on the LAN address.** The mode's redirect skips them, the health
  check, relays, and any request without `X-Forwarded-Proto`.
- **Raise `VIGIL_HSTS_SECONDS` only once your certificate is known to renew.** Browsers
  that saw it refuse plain HTTP for that long, whatever you change afterwards.

> **Security note.** The proxy or tunnel should be the only route to Vigil, and must
> always set the forwarded headers itself. The shipped `docker-compose.yml` still
> publishes `9200:8000` for LAN use. If nothing on your LAN needs it, remove that
> `ports:` mapping or firewall it.

Point the agent at the same URL: in the agent's `agent.yml`, set the server URL
to your `VIGIL_PUBLIC_URL`. New enrollments need no thought — once
`VIGIL_PUBLIC_URL` is set, the install one-liner under **Settings → Agent
Binary** hands out that URL rather than whatever address you happen to be
browsing from, so an agent enrolled over the LAN still checks in after it
leaves. Agents enrolled *before* you set the variable keep the old address and
need `agent.yml` updated (or a re-install) to follow you off-LAN.

If a relay is connected, that one-liner and the Add Host wizard use the relay's
address instead. The wizard's **Checks in with** field still lets you pick the
dashboard.

---

## Option A — Cloudflare Tunnel (public hostname, no open ports)

Best when you want a real `https://vigil.example.com` on a domain you control,
with TLS handled by Cloudflare and **no inbound ports** opened on your network.

1. In the [Cloudflare Zero Trust dashboard](https://one.dash.cloudflare.com) →
   **Networks → Tunnels**, create a tunnel and copy its **token**.
2. Add a **public hostname** to the tunnel: e.g. `vigil.example.com` → service
   `HTTP` → `http://web:8000` (the compose service name and internal port).
3. In your `.env` next to `docker-compose.yml`:
   ```dotenv
   TUNNEL_TOKEN=eyJhIjoi...           # from step 1
   VIGIL_PUBLIC_URL=https://vigil.example.com
   ```
4. Start the stack with the tunnel profile:
   ```bash
   docker compose --profile tunnel up -d
   ```
   The bundled `cloudflared` service connects out to Cloudflare; agents and your
   browser reach `https://vigil.example.com` from anywhere.
5. (Recommended) remove or firewall the `web` service's `9200:8000` port
   mapping so the tunnel is the only path in.

## Option B — Tailscale (private overlay, no public exposure)

Best when you only need *your own* devices (and agent hosts on your tailnet) to
reach Vigil — nothing is published to the public internet.

1. Install Tailscale on the Docker host and `tailscale up`. Note its tailnet
   name, e.g. `vigil-host.tailnet-1234.ts.net`.
2. Expose Vigil over Tailscale. Simplest is plain HTTP on the tailnet IP
   (port `9200`); for HTTPS use Tailscale Serve:
   ```bash
   tailscale serve --bg http://localhost:9200
   ```
   which gives you `https://vigil-host.tailnet-1234.ts.net` with a tailnet cert.
3. In `.env`:
   ```dotenv
   VIGIL_PUBLIC_URL=https://vigil-host.tailnet-1234.ts.net
   ```
   (If you use plain HTTP on the tailnet IP instead, set
   `VIGIL_PUBLIC_URL=http://100.x.y.z:9200`, which leaves the TLS mode `off`.)
4. `docker compose up -d`. Install agents on tailnet hosts pointing at the
   `ts.net` URL.

## Option C — Any reverse proxy (nginx, Caddy, Traefik)

If you already run a reverse proxy that terminates TLS:

1. Proxy your hostname to `http://<docker-host>:9200`, forwarding the standard
   headers:
   ```nginx
   location / {
       proxy_pass http://127.0.0.1:9200;
       proxy_set_header Host $host;
       proxy_set_header X-Forwarded-Proto $scheme;
       proxy_set_header X-Forwarded-Host $host;
       proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
   }
   ```
   (Caddy sets `X-Forwarded-*` automatically.)
2. In `.env`:
   ```dotenv
   VIGIL_PUBLIC_URL=https://vigil.example.com
   ```
3. `docker compose up -d`.

---

## Post-quantum TLS

**Nothing to configure.** Every recipe above reaches Vigil over TLS that someone
else terminates, and the two ends that matter — Cloudflare's edge and a current
agent or browser — already negotiate a hybrid key exchange
(`X25519MLKEM768`, ML-KEM-768 combined with X25519) on their own. A tunnel you
did not build is not the thing this section is about; it is already post-quantum,
and nothing here will make it less so.

The hybrid key exchange protects a recorded session against a future attack on
plain X25519 — the traffic an adversary can store today is the reason to prefer
it. It is a key-exchange preference only: it does not touch Vigil's task signing,
which has its own hybrid Ed25519 + ML-DSA-65 layer (docs/wire-protocol.md
section 4).

**Where you choose the groups yourself:**

| What | Groups | To get the hybrid one |
|---|---|---|
| Cloudflare Tunnel (Option A) | Cloudflare's choice | nothing — its edge already offers `X25519MLKEM768` |
| Tailscale Serve (Option B) | tailscaled's choice | nothing needed; a current tailscaled offers it |
| nginx / Caddy / your own proxy (Option C) | your config's | OpenSSL **≥ 3.5** on the proxy, and the group list below |
| The relay container, serving its own cert (`RELAY_TLS_CERT`/`_KEY`) | Vigil's own | nothing — it has asked for `X25519MLKEM768` first since 2027.1.0 |

Vigil terminates TLS itself only in that relay container: when
`RELAY_TLS_CERT` and `RELAY_TLS_KEY` are set it builds an `ssl.SSLContext` and
asks for the hybrid group first, falling back to its defaults quietly if this
OpenSSL has never heard of the name (`relay/vigil_relay/__main__.py`). The web
container is served over plain HTTP behind whichever proxy you put in front of it.

For Option C, with OpenSSL 3.5+ that is:

```nginx
ssl_conf_command Groups X25519MLKEM768:X25519:secp256r1:secp384r1;
```

Both ends need a TLS build that knows the group — OpenSSL **≥ 3.5**, or another
stack that offers it, as Cloudflare's edge does — and an older peer on either side simply negotiates plain
X25519, which is what happens today and what happens if you omit the line.
Nothing about Vigil's certificates, ports or URLs changes, and no deployment
breaks by leaving this alone.

To see what a listener actually offered, from a machine with OpenSSL 3.5+:

```bash
openssl s_client -connect vigil.example.com:443 </dev/null 2>/dev/null | grep "Negotiated TLS1.3 group"
```

A hybrid handshake prints `Negotiated TLS1.3 group: X25519MLKEM768`. `X25519`
there means the plain curve won, which is a fallback and not an error.

---

## Troubleshooting

- **`Bad Request (400)` / `DisallowedHost`** — `VIGIL_PUBLIC_URL` host isn't in
  `ALLOWED_HOSTS`. Confirm the URL exactly matches the hostname you browse to
  (no path, no trailing slash). You can still set `DJANGO_ALLOWED_HOSTS`
  manually for extra hosts.
- **`Origin checking failed` / `CSRF verification failed` on login/POST** — the
  browser origin isn't trusted. `VIGIL_PUBLIC_URL` should have added it; if you
  reach Vigil at additional origins, add them to
  `DJANGO_CSRF_TRUSTED_ORIGINS` (scheme included).
- **Login redirects to `http://` or cookies don't stick** — set
  `VIGIL_TRUST_PROXY=true` (so Django sees HTTPS) and `VIGIL_SECURE_COOKIES=true`.
- **Agent shows offline over the tunnel** — check the agent's server URL matches
  `VIGIL_PUBLIC_URL` and that the tunnel/proxy forwards to `web:8000`
  (Cloudflare) or `:9200` (host reverse proxy).
