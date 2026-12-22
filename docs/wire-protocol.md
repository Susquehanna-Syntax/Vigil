# The agent wire protocol

How a Vigil agent talks to the server: transport, registration, check-in, the
task envelope, signing and the `when:` expression language. The two vector files
under `protocol/conformance/` make it testable. Everything here comes from the
code named in each section; when they disagree, the code wins and this page is
a bug.

- Server side: `server/vigil/signing.py`, `server/apps/hosts/api_schema.py`,
  `server/apps/hosts/views/agent.py`.
- Agent side: `agent/vigil_agent/client.py`, `agent/vigil_agent/verify.py`,
  `agent/vigil_agent/expression.py`.

## 1. Transport

Every call is HTTPS with a JSON body and a JSON response. The agent verifies
the server's TLS certificate on every request; there is no option to turn that
off (`agent/vigil_agent/client.py` module docstring). Agents connect outward —
the server never opens a connection to a host.

**Authentication.** An agent signs every request with its own Ed25519 key, and
says which host it is in one of two ways:

```
Authorization: Bearer <agent_token>          until the server confirms its key
Vigil-Agent-Id: <hex SHA-256 of the token>   from then on
```

plus, on both, `Vigil-Agent-Signature` ("Request signing" below). Every relay and
proxy on the path can read and reuse a token; a signature they can only pass on.

The server answers 401 with `{"error": ...}` for an unknown agent or a signature
that does not verify. Check-in is the only endpoint that accepts a host that has
not been approved yet (a pending host has to check in to reach the enrolment
queue); every other endpoint answers 403
`{"error": "This host has not been approved"}` for a pending or rejected host.

What a request with a token and *no* signature may do is the server's
`VIGIL_AGENT_LEGACY_BEARER`:

| Value | A token alone may |
|---|---|
| `all` | Do everything. The 2027.1 default, so older agents keep working. |
| `unkeyed` | Do everything, but only for a host with no key on file. |
| `checkin` | Only check in, for a host with no key. Nothing it reports is stored; the answer has `"auth": "token-only"` and at most an `update_agent` task, which the server queues itself, once a day. |
| `off` | Do nothing. |

A refusal is 401 `{"error": "Signed agent request required", "upgrade": "update the agent"}`.

**Errors.** A 4xx body is `{"error": ...}` or DRF's `{"detail": ...}`; both keys
are optional (`HostsErrorSerializer`), so read whichever is present.

### Registration

`POST /api/v1/register`. Unauthenticated by design — this is how a host gets
into the enrolment queue. Request body (`HostsRegisterSerializer`):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `agent_token` | string | yes | 16-128 letters, digits, `-` or `_`. The credential for every later call. |
| `hostname` | string | yes | What the host calls itself. |
| `machine_id` | string | no | Stable machine fingerprint. Fills an empty one; a different one is left for check-in to judge. |
| `os` | string | no | e.g. `Linux 6.9.0-15-generic`. |
| `kernel` | string | no | Kernel release. |
| `tags` | list of string | no | Seeds the host's tag list, namespaced under `agent:*`. |
| `public_key` | string | no | Standard base64 of this agent's raw 32-byte Ed25519 public key (issue #66). Stored for a new host only when that key signed this request; otherwise ignored. |
| `key_id` | string | no | First 16 hex of SHA-256 over those bytes. The server derives it from `public_key`; the copy is informational. |

Response (`HostsRegisterResponseSerializer`) — a new host answers 201, an
already-known token answers 200 with the same shape:

| Field | Type | Meaning |
|---|---|---|
| `id` | string | The host's id. |
| `status` | string | `pending` until an admin approves the host. |

A token whose host already has a key on file refuses a different one with
409 `{"error": "agent key already registered; rotate with a signed request"}`:
re-registering must never move a machine's future signatures to another
identity. The stored key is unchanged, and so is every other field the refused
request carried. A register that changes nothing else answers 200 as before.

An *existing* host is never given a key by registration, only by check-in
(section 2). An agent whose key the server has confirmed does not register at
all, since that would show its token to every relay.

### Request signing

```
Vigil-Agent-Signature: v1 kid="<key id>" ts="<unix seconds>" nonce="<32 hex>" sig="<base64>"
```

`sig` is Ed25519 over these lines, joined with LF and with none at the end:

```
VIGIL-AGENT-SIG-v1
<METHOD>
<path and query, as the dashboard receives them>
<hex SHA-256 of the raw body>
<ts>
<nonce>
```

- The key id is the first 16 hex characters of SHA-256 over the raw 32-byte public key.
- Behind a tenant relay (`https://relay/t/<tenant>`) the agent signs the path without
  that prefix, because the relay removes it.
- `ts` must be within 300 seconds of the server's clock. A check-in a relay kept while its
  link was down may be older (section 2). A nonce is accepted once.
- A refusal is a 401 with one of `malformed signature`, `unknown key id`, `timestamp outside window`,
  `nonce replayed` or `bad signature`. A signature by a key the server does not hold counts
  as none when a token came with it and `VIGIL_AGENT_LEGACY_BEARER` is `all`, so an agent that
  lost its data directory keeps working on its token.
- A session WebSocket is signed as a `GET` with an empty body.
- `server/apps/hosts/test_fixtures/agent_sig_v1.json` is a worked example both sides test
  against.

This key is the agent's. It has nothing to do with the server's task-signing key (section 4).

**Which key the server holds.** An agent that advertises `agent_key` gets
`agent_key` in every check-in response:

```
{"key_id": "<id or empty>", "renew": false, "issued": <unix seconds>, "sig": "...", "sig_pq": "..."}
```

`sig` is the server's task-signing key over the sorted JSON of
`{"v": 1, "type": "agent-key", "agent": <hex SHA-256 of the token>, "issued", "key_id", "renew"}`;
`sig_pq` is the ML-DSA half for a `signed_pq` agent, under context `vigil-agent-key-v1`.
The agent ignores one that does not verify or is older than the newest it took. Once
`key_id` names its key it stops sending its token. A 401 to a check-in signed by a key the
server does not hold carries `agent_key` too, and only that makes the agent send its token
again. A plain 401 never does, because any relay could answer one.

**First key.** Stored from the first check-in or registration *signed by that key*, once.

**Replacing a key.** An admin asks for it, and `renew` becomes true. The agent makes a new
key, keeps the old one, and sends `next_key` in its check-ins, still signed with the old key:
`{"public_key", "proof"}`, where `proof` is the new key's signature over
`VIGIL-AGENT-KEY-v1`, the hex SHA-256 of the token and the new public key, joined with LF. The
server swaps the keys and the agent does the same when `key_id` names the new one. If that
answer is lost, the refusal of its next check-in says it again.

**Revoking a key.** The key stops working at once and is never accepted for that host again. Its
sessions close and the host goes back to pending. `renew` tells the agent to make a new key;
the server takes it only after an admin allows one.

### Endpoints the agent calls

All from `agent/vigil_agent/client.py`; `<base>` is the configured server URL.

| Method and path | Function | Purpose |
|---|---|---|
| `POST /api/v1/register` | `register` | Enrol this agent (above). |
| `POST /api/v1/checkin` | `checkin` | Report state, receive tasks (section 2). |
| `POST /api/v1/tasks/result/` | `report_result` | Hand back a finished task's state and output. Body: `task_id`, `state` (a terminal state), `output` (capped at 2,000,000 characters by the agent, saying so in the text when it truncates), and `steps` when the task had steps. The task must belong to the calling host. |
| `POST /api/v1/agent/log-tail/<session>/` | `post_log_lines` | Ship new log lines for a live container tail. Body `{"lines": [...]}`; the response's `continue` tells the agent whether anyone is still watching. |
| `GET /api/v1/agent/stack-env/<ticket>/` | `fetch_stack_env` | Redeem a deploy's one-time ticket for the stack's `.env` text: `{"env": "..."}`. |
| `GET /api/v1/agent/stack-source/<ticket>/` | `fetch_stack_source` | Redeem a source ticket for the packed folder of a Git stack (raw bytes, at most 20 MiB; the caller checks the signed sha256). |
| `POST /api/v1/agent/stack-adopt/<ticket>/` | `post_stack_read` | Hand an adopted stack's files back to the server over the agent's own connection. |
| `GET /api/v1/agent/registry-auth/?registry=<host>` | `fetch_registry_auth` | The private-registry login the server holds for this host; anything but a 200 with a `username` means "pull anonymously". |

### Volume backups and restores

The tasks `volume_backup` and `volume_restore` only start the work. The agent does it on
a thread of its own and reports here. Each address belongs to one backup or restore, and
answers only the host whose stack it is of. All of them are `POST`.

| Path | Purpose |
|---|---|
| `/api/v1/agent/volume-backups/<id>/parts/` | `{"from_part": n, "count": n}` → `{"parts": [{"part": n, "url": "..."}]}`: signed addresses to `PUT` 32 MiB parts to, good for an hour. |
| `/api/v1/agent/volume-backups/<id>/finish/` | `{"size", "sha256", "etags": [...]}` or `{"error"}`, either with a `warning`. |
| `/api/v1/agent/volume-restores/<id>/source/` | → `{"url": "..."}`: a signed address to read the backup from, good for an hour. |
| `/api/v1/agent/volume-restores/<id>/finish/` | `{"volume"}` or `{"error"}`, either with a `warning`. |

A 503 means try again: the storage did not answer. A 404 or 409 means the server does not
want it any more. `finish` may be sent twice. The key of a backup is in the task,
encrypted to the agent's own key, because relays can read a task.

## 2. Check-in

`POST /api/v1/checkin`, authenticated as above, both bodies below are JSON objects.

### Request body (`HostsCheckinBodySerializer`)

Every field is optional: an agent too old to report one omits it and the server
keeps what it already knew. That convention runs through the whole body — an
absent key means "this agent cannot tell you", never "the answer is zero or
empty".

| Field | Type | Meaning |
|---|---|---|
| `hostname` | string | Reported hostname. |
| `os` | string | OS name and release. |
| `kernel` | string | Kernel release. |
| `machine_id` | string | Stable machine fingerprint. When it differs from the one on file the host goes back to pending with an alert, since a copied disk or config would look the same. For a host with a key, an unsigned check-in that tries this is refused. |
| `mode` | string | The agent's own mode; the agent is authoritative about what it will execute. |
| `vigil_version` | string | Agent version, for the server's feature gating. |
| `key_ack` | string | The next signing key this agent already holds (base64, 44 chars), so a rotation knows who is ready. |
| `public_key` | string | This agent's Ed25519 public key (issue #66), sent on every check-in from an agent that has one. Stored only as "Request signing" (section 1) says. |
| `key_id` | string | That key's id, first 16 hex of its SHA-256. Informational. |
| `next_key` | object | A new key and its proof, while the server is asking for one ("Request signing"). |
| `allowlist` | list of string | Actions this agent will run. Empty is meaningful ("nothing"). |
| `allow_reprovision` | boolean | Whether this host accepts reprovisioning tasks. |
| `allow_remote_shell` | boolean | Whether it will open a live shell for a human. |
| `allow_remote_desktop` | boolean | Same, for RDP. |
| `runs_as_root` | boolean | A managed agent left unprivileged fails every task, so the server marks such a host. Omitted on Windows. |
| `poller` | boolean | Whether this agent's own `agent.yml` says `poller: true`. Only the check-in writes it; the dashboard never does. A poller is handed device checks (section 4, Device checks). Agents from 2026.17 always send it. Absent keeps the stored value. |
| `check_results` | list of object | Results of the device checks this poller ran since its last check-in: at most 500, each `{"check": "<uuid>", "ok": bool, "latency_ms": number or null, "detail": string, "at": ISO 8601 time, ...}`. Sent only when there are results (agents from 2026.17). Results for a check the server did not hand this poller are dropped. `detail` is kept to 300 characters; other keys are kept as `extra` (scalars only, at most 20). |
| `features` | list of string | Task-language features this agent understands (`signed_v2`, `signed_pq`, `relevant`, …). The server will not dispatch what the agent cannot read; see section 4 for what `signed_v2` and `signed_pq` do. A check-in that omits the key keeps what the host last reported. |
| `features_more` | list of string | The features past the first 20. Servers before 2027.1 take a `features` list longer than 20 for a corrupt one and keep none of it, so an agent never sends more there. A newer server reads both as one list. Left out when there are no more. |
| `reboot_required` | boolean | Absent means too old to report; an explicit `false` writes. |
| `agent_update` | object | How a self-update ended, sent on each check-in until one carrying it succeeds: `state` (`confirmed`, `rolled_back` or `not_applied`), `from_version`, `to_version`, `running` (the version now running) and `reason`. Absent on every other check-in. The server stores it for display with its own timestamp and decides nothing from it. |
| `tags` | list of string | Namespaced under `agent:*` on the way in. |
| `inventory` | object | Custom inventory columns. |
| `software` | object | Installed-software list; absent means "nothing new to store". |
| `windows_updates` | object | Count of pending Windows updates; absent = cannot count. |
| `windows_update_list` | object | Per-update rows, sent only after a fresh scan. |
| `container_engines` | list of object | Docker/Podman engines found on the host. |
| `docker_containers` | list of object | Absent = Docker unavailable; an empty list means "no containers now". |
| `docker_resources` | object | Container resource usage. |
| `network` | object | Network snapshot for the topology view; absent keeps the previous one. |
| `metrics` | list of object | The metric samples collected this cycle. |

### Response (`HostsCheckinSerializer`)

What an approved agent gets back:

| Field | Type | Meaning |
|---|---|---|
| `status` | string | `"ok"`. |
| `public_key` | string | The task-signing public key, base64 Ed25519. Pinned on first use; see section 4. |
| `key_rotation` | object, optional | `{"next", "sig", "next_pq", "next_pq_sig"}` — present only while a rotation is under way (section 4). |
| `agent_key` | object, optional | Which signing key the server holds for this host ("Request signing"). Only for an agent that advertised `agent_key`. |
| `auth` | string, optional | `token-only` when an unsigned check-in got nothing but the agent upgrade. |
| `public_key_pq` | object, optional | `{"pq", "sig"}` — this server's ML-DSA-65 public key and the Ed25519 signature binding it to `public_key`. Present only for an agent that advertised `signed_pq` (section 4). |
| `tasks` | list of task envelope | This host's tasks, signed; section 3. |
| `relays` | list of string | Fallback relay URLs, in priority order. |
| `direct` | boolean | Whether the dashboard itself still takes agents. |
| `relays_issued` | integer | Issue time of the relay list, so an agent refuses a replayed older one. |
| `relays_sig` | string | Signature over the relay list, bound to this agent's token fingerprint: a relay that could hand the list unsigned could point every agent at an address it controls. |
| `software_digest` | string | Digest of the software list the server holds; empty when it holds none. The agent resends its list only when this differs from its own. |
| `agent_support` | object, optional | The supported-agent window this server declares (see "Supported agent window" below), and where this agent sits in it: `{"minimum", "current", "supported"}`. Agents predating the window ignore it; an agent whose `agent_version` has never been reported gets `supported: false`. |
| `checks` | list of object, optional | Only when this host is a poller (`agent.yml` `poller: true`): the device checks it must run, sorted by `id`. Each is `{"id", "kind" (icmp, tcp, http or dns), "params", "interval"}` (seconds). Absent for every other host. |
| `checks_issued` | integer, optional | Issue time of the check list, so an agent refuses a replayed older one. Present with `checks`. |
| `checks_sig` | string, optional | Signature over the check list, bound to this agent's token fingerprint, built exactly like `relays_sig`. An agent runs only the checks from a list that verifies. Present with `checks`. |

### Supported agent window

Each server release declares one minimum supported agent version —
`settings.VIGIL_AGENT_MIN_SUPPORTED`, the agent two minor releases back — and
reports the window to every agent on every check-in as `agent_support`:

```json
{"minimum": "2026.16.0", "current": "2027.1.0", "supported": true}
```

- **The minimum is inclusive.** `minimum <= vigil_version` is supported, and
  the comparison is numeric segment by segment (`2026.10.0` is newer than
  `2026.9.0`). An agent that reports no version or an unparseable one counts
  as not supported: the server cannot place it in the window.
- **Below the window, an agent keeps working.** It is flagged and alerted —
  never refused. The window decides nothing about which tasks run; the gates
  that do refuse (the reboot deferral gate's `_REBOOT_GATE_MIN_AGENT_VERSION`, the
  `features` negotiation) name their own required versions independently,
  because those are capability facts, not support policy.
- An agent newer than `current` is supported: a server rollback must not
  brand a fleet ahead of itself as outdated.

### A check-in that arrives late (a relay's replay)

A relay whose uplink is down answers the agent itself with
`{"status": "queued", "tasks": []}` and keeps the check-in on disk (`relay/README.md`).
When the uplink comes back it sends what it buffered, adding one top-level frame
key of its own, `"replayed": true`; the frame on disk is unchanged, so a queue an
older relay wrote replays just the same. The dashboard's link turns that key into
one header on the request it makes upstream, `X-Vigil-Replayed: 1`, written after
its own attestation — and because it drops every `X-Vigil-*` the agent wrote
before writing any of its names, an agent cannot claim its own check-in was
buffered.

The reply nobody is waiting for would otherwise be read as a live check-in: every
PENDING task signed and marked dispatched to arrive at no one (and expired later
as if it had run), `last_checkin` moved to now so an OFFLINE host reads ONLINE on
news from whenever it was recorded, and its offline alert resolved. So a replayed
check-in stores its `metrics` — those are the host's own readings, taken when the
agent really did sample them — and changes nothing else about the host: no task
dispatch, no `last_checkin`, no `status`, no metadata. It answers 200 with
`{"status": "ok", "tasks": []}` — the two keys of a check-in reply above, with no
task in it; the relay throws that away and the agent keeps the `queued` answer it
was given.

A signed check-in is usually older than the
signature window by the time it is replayed. For a replayed check-in only, the
server skips that time limit; the signature and its nonce are still checked.

Nothing here needs both ends at once. An older relay sends no `replayed` key, so a
new server sees an ordinary live check-in; a new relay talking to an older server
sends a frame key and a header that server ignores, so it behaves as it does
today. The agent is unchanged and notices nothing: the wire between agent and
relay, and the reply it reads, are exactly what they were.

## 3. Task envelope

A task handed out at check-in (`HostsTaskSerializer`):

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Task id (UUID). Also the `task_id` to report against. |
| `host_id` | string | The host this task was created for; a v2 signature binds it to the receiving agent instead. |
| `action` | string | Action name from the server's action registry. |
| `params` | object | Action parameters. |
| `nonce` | string | Unique per task, and covered by the signature. The agent remembers every nonce it has accepted or refused until the task could no longer pass its TTL check (measured from the later of its own clock and `dispatched_at`), and refuses a task whose nonce it has seen. |
| `signature` | string | Base64 Ed25519 over the canonical payload — section 4. An agent rejects a task whose signature does not verify with its pinned key. |
| `sig_v` | integer, optional | `2`, and only for an agent that advertised `signed_v2`. Its absence on a v2-advertising agent means the envelope was not signed as v2 — reject it. |
| `sig_pq` | string, optional | Base64 ML-DSA-65 over **the same canonical payload** as `signature`, present only for an agent that advertised `signed_pq` (section 4). |
| `ttl_seconds` | integer | How long the task may sit before the agent must refuse it. |
| `dispatched_at` | date-time | When the signed payload went on the wire. Current agents time the TTL from this, so a task that waited days for a schedule window is still processable. Agents refuse a dispatch time more than 10 minutes ahead of their own clock. |
| `created_at` | date-time | Kept for agents predating `dispatched_at`; do not use it as a freshness proof. |

## 4. Signing

Task signatures are Ed25519, made with the server's task-signing key and
verified against the public key the agent pinned (`server/vigil/signing.py`
signs; `agent/vigil_agent/verify.py:verify_task_signature` rebuilds the same
bytes to verify).

### Canonical payload — what another language must reproduce

The signed bytes are exactly:

```
json.dumps(fields, sort_keys=True).encode()
```

with Python's **default separators** (`", "` between entries, `": "` between key
and value) and **`ensure_ascii` on**. Concretely: object keys in Unicode
code-point order at every nesting level, one space after each `,` and `:` and no
whitespace elsewhere, numbers in Python's `repr`, `true`/`false`/`null` lower
case, and any non-ASCII character escaped as `\uXXXX`. `"café"` is signed as
`caf\u00e9`, so the bytes are pure ASCII; a signer that emits raw UTF-8 does not
match. `protocol/conformance/signing.json` pins this with a case whose params
carry nested objects, a list, and `"café"`.

### v1 field set

Six fields, all at the top level:

| Field | Source |
|---|---|
| `id` | task id as a string |
| `host_id` | host id as a string |
| `action` | action name |
| `params` | the params object, verbatim |
| `nonce` | task nonce |
| `ttl_seconds` | integer |

### v2 field set (`sign_task_v2`, SEC-4)

The six v1 fields plus three more:

| Field | Source |
|---|---|
| `dispatched_at` | the dispatch timestamp, ISO 8601 with offset — exactly the string the agent received as `dispatched_at` |
| `agent` | lowercase hex SHA-256 of the agent's token (`agent_fingerprint`). The agent knows its token, not its host id, so this is the identity both ends can compute; it is how the token is stored server-side too. |
| `v` | the integer `2` |

v1 left the dispatch time unsigned, so whoever relayed a task could restart its
TTL, and it named a target host the agent never checked. **An agent that
advertises `signed_v2` accepts only v2**: verifying a v2-advertising agent's
task with an `agent_token` requires `sig_v == 2` and a string `dispatched_at`,
and rejects the task otherwise — accepting v1 there would let a relay strip both
bindings. A task with no signature at all is rejected outright.

### Device checks

The check list is signed the same way as the relay list (`vigil.signing`, the
task key, the canonical form above). The payload is
`{"v": 1, "type": "check-list", "agent": <token fingerprint>, "issued": <integer>,
"checks": [{"id", "kind", "params", "interval"}, ...]}`, serialised with
`json.dumps(payload, sort_keys=True)` and signed with Ed25519. The `type` field
keeps this signature from being mistaken for a relay list or a task, and
`agent` stops a poller from replaying a list signed for another agent. The
response carries the payload's `checks`, `issued` (as `checks_issued`) and the
base64 signature (as `checks_sig`); a verifier rebuilds the payload from those
and the agent's own fingerprint. A discovery scan is handed over the same way, as
`scan`, `scan_issued` and `scan_sig` (`apps.hosts.discovery.signed_scan`).

### Key rotation

While a next key is on offer, the check-in response carries
`key_rotation = {"next": <base64 public key>, "sig": <base64 signature>}`
(`HostsKeyRotationSerializer`, `server/vigil/signing.py:rotation_statement`).
The signed statement is `rotation_payload`:

```
json.dumps({"type": "key-rotation", "v": 1, "next": next_pub}, sort_keys=True)
```

signed by the key currently in use. The agent holds a next key **only when the
key it already trusts verifies that statement**
(`agent/vigil_agent/verify.py:rotation_payload`, `_statement_ok`); it then
acknowledges the key as `key_ack` on later check-ins and moves over when the
server starts presenting it. The `"type"` field keeps a rotation statement from
being mistaken for anything else the task key signs (tasks, relay lists, session
tickets), which never carry a `type`.

### Hybrid post-quantum signatures (`signed_pq`)

An Ed25519 signature is worth exactly as much as the key behind it, and a key
recorded today can be broken tomorrow — by then the recorded traffic is already
what an adversary wants. So `server/vigil/pqsign.py` adds ML-DSA-65 (FIPS 204)
beside Ed25519 rather than in place of it: **both** signatures cover **the same
bytes**, and both must verify for an agent that holds a PQ key.

`signed_pq` is the feature name an agent adds to its check-in `features`, always
together with `signed_v2`: a v1 envelope has no dispatch time or agent identity
to sign, so there is nothing worth signing twice. For such an agent only:

- every task in the response carries `sig_pq` beside `signature`;
- the response carries `public_key_pq = {"pq", "sig"}`
  (`HostsPqKeySerializer`, `server/vigil/pqsign.py:pq_key_statement`).

An agent that does not advertise it gets today's response, key for key — no new
field to trip over. The same is true of a server that cannot make an ML-DSA key
(a `cryptography` older than 46, or one built without the backend): every PQ
entry point answers `None`, the check-in response is unchanged, and the startup
checks say so in one line. Agents never learn a PQ key in that case, so they keep
verifying Ed25519 alone — which is the whole point of a hybrid scheme: losing the
new half must cost nothing that the old half already covered.

**The key, derived not generated.** The ML-DSA private key is an HKDF expansion
of the existing Ed25519 seed, so an install gains a second key without gaining a
second secret, and rotating `VIGIL_SIGNING_KEY_SEED` rotates both together:

```
seed = HKDF(SHA-256, length=32, salt=None, info=b"vigil-task-mldsa65-v1").derive(ed25519_seed32)
pq   = MLDSA65PrivateKey.from_seed_bytes(seed)
```

`PQ_INFO` is part of the wire contract: changing it changes every derived key on
every install, which an agent would read as a hostile key swap.

**The binding statement.** `public_key_pq.pq` is the active PQ public key
(base64; 1952 bytes) and `public_key_pq.sig` is what makes it trustworthy — the
*active Ed25519 key's* signature over:

```
json.dumps({"type": "pq-key", "v": 1, "ed": <active ed25519 pub>, "pq": <pq pub>}, sort_keys=True)
```

An agent verifies `sig` with the key it pinned (or was installed with) before it
stores `pq`. A PQ key is never handed out on its own: it can only ever be
introduced by the Ed25519 identity that already owns this agent's trust, so a
server that grows a PQ key cannot have grown a different identity along with it.

**Tasks.** `sig_pq` is an ML-DSA-65 signature over exactly the v2 field set in
section 4 — `task_v2_payload`, the same bytes as `signature` — under the context
`vigil-task-v2`. Contexts name what is signed and are never reused:

| Constant | Context | Signed |
|---|---|---|
| `CTX_TASK` | `vigil-task-v2` | a task's v2 canonical payload |
| `CTX_RELAYS` | `vigil-relays-v1` | the fallback relay list (pq.3) |
| `CTX_CHECKS` | `vigil-checks-v1` | the device-check list (pq.3) |
| `CTX_SCAN` | `vigil-scan-v1` | a discovery scan (pq.3) |
| `CTX_TICKET` | `vigil-ticket-v1` | a live-session wake ticket (pq.3) |
| `CTX_ROTATION` | `vigil-key-rotation-v1` | a rotation's next key pair |

Unlike Ed25519, ML-DSA is **not deterministic**: signing the same bytes twice
gives two different valid signatures. A vector file therefore pins a PQ *public
key and verification*, never a PQ signature to reproduce byte for byte.

**The three signed lists (pq.3).** The relay list, the device-check list and the
discovery scan are handed to an agent away from any task, and each is a payload of
its own; for a `signed_pq` agent each carries the second signature beside the
Ed25519 one, over exactly the bytes that one covers:

| Response field | Ed25519 | ML-DSA, same bytes | Context |
|---|---|---|---|
| relay list | `relays_sig` | `relays_sig_pq` | `vigil-relays-v1` |
| device-check list | `checks_sig` | `checks_sig_pq` | `vigil-checks-v1` |
| discovery scan | `scan_sig` | `scan_sig_pq` | `vigil-scan-v1` |

The field name is what the context names, and the pairing is why both are needed:
a relay that held a genuine PQ signature for one list could otherwise present it as
another's. The helpers take the decision as a keyword —
`signed_relay_list(fingerprint, signed_pq=True)` and its two siblings, all with
`signed_pq=False` as the default — so nothing that does not ask for it can grow the
field by accident. A poller's check list and scan appear only for a host whose last
check-in said `poller: true`, exactly as before this phase; the new fields land in
the same objects, never beside an Ed25519 payload of a different shape.

**Wake tickets (pq.3).** `/api/v1/agent/wake` (`agent/vigil_agent/sessions.py`)
hands out session tickets, and `apps/remote/tickets.py:make_ticket` signs each the
same hybrid way: for a host whose agent advertised `signed_pq`, the ticket carries
`sig_pq` over its canonical body under `vigil-ticket-v1`, and that agent refuses one
without it. A ticket is minted by an endpoint that never sees a check-in body, so
the answer comes from `Host.agent_requests_pq()` — the same features list the
check-in view reads, as the agent itself last reported it.

**What the rule costs when ML-DSA is missing.** `sign_pq` returns None where this
install cannot derive a key, and then no `*_sig_pq` field appears at all. An agent
with a PQ key pinned refuses those lists and tickets; an agent with none verifies
Ed25519 alone and notices nothing. That is the hybrid bargain in both directions:
losing the new half must not silently re-open what the old half covered, and must
not quietly pretend it did.

An agent checking in with no `features` key at all keeps the list its last
check-in reported — as it does for every other check-in field — so an upgrade is
honoured from the check-in that announces it and survives one that reports
nothing.

**Rotation.** While a next key is on offer, `key_rotation` carries two more
fields for an agent that advertised `signed_pq`
(`server/vigil/signing.py:rotation_statement`). Other agents get the Ed25519
pair alone, exactly as before:

```
{"next": <next ed25519 pub>, "sig": <ed25519 sig over rotation_payload(next)>,
 "next_pq": <pq derived from the next seed>,
 "next_pq_sig": <ML-DSA sig by the CURRENT pq key, context vigil-key-rotation-v1, over
                 json.dumps({"type": "key-rotation", "v": 1, "next": next_pub,
                             "next_pq": next_pq}, sort_keys=True)>}
```

An agent accepts `next`/`next_pq` only when *both* signatures verify — under
Ed25519 with the key it trusts, and under ML-DSA with the PQ key it holds. The
two keys move as one unit: a rotation that switched Ed25519 alone would strand
every PQ-capable agent on a signature whose key no longer exists.

**The downgrade rule the agent applies (pq.2, extended by pq.3).** Once an agent
holds a PQ key for this server, the second signature is required: a task from that
server with a valid Ed25519 signature and no valid `sig_pq` is refused, as is a
rotation statement whose PQ half does not verify, a relay list / device-check list /
discovery scan without its `*_sig_pq` (the list is ignored whole, exactly as one
whose Ed25519 half fails), and a wake ticket without its own — which opens no
session. Without the rule, "the second signature is
optional" means one dropped by a relay in transit, which is precisely the
strip-the-upgrade failure `signed_v2` closed for v1. An agent that has never
learned a PQ key verifies exactly what it verifies today.

How the agent keeps its PQ key (`agent/vigil_agent/verify.py`):

- `server_pq_key.pin` in the data directory, JSON `{"ed", "pq"}`, mode 0600:
  the PQ key and the Ed25519 key that introduced it. The first valid statement
  wins (trust on first use, like the Ed25519 pin); a different key from the same
  identity is refused with a CRITICAL log naming the file.
- A rotation accepted under the rule is stored with its PQ half and becomes a
  link in `server_public_key.chain` at the switch. The PQ key in force is found
  by walking the verified chain from the pin, so the two keys can never be out
  of step on disk.
- The rule fails closed. A pin that cannot be read, a pin for an identity
  outside the chain, a chain link without a valid PQ half, or a `cryptography`
  that has lost ML-DSA all mean every task is refused until the pin file is
  deleted. Deleting it is the deliberate way back to Ed25519 alone, for example
  before downgrading the server to a release without `signed_pq`.

### Live docker sessions (`docker_live`, 2027.1)

An agent advertises `docker_live` when `allow_live_docker` is on (the default)
and a container engine answers `/_ping` (probed at most every 10 minutes, never
blocking a check-in more than 2 s). The server may then open a remote session of
kind `docker` through the usual wake ticket. A host polls the wake
endpoint only while it allows some kind of session.

Frames are JSON text, one object each: `{"id": <int>, "op": <name>, ...}` in;
`{"id", "ok": true, "data"}` or `{"id", "ok": false, "error"}` out. A stream op
answers `{"id", "ok": true, "stream": "sN"}` and then pushes
`{"stream", "event"}` until `{"op": "cancel", "stream": "sN"}`; at most 32
streams per session, and the server holds each browser to 8.

One session serves every permitted browser on its host: the server forwards a
browser's request id unchanged while it is unambiguous and rewrites colliding
ones in both directions, so ids on this wire stay unique in flight. Stream
events reach only the browser that opened the stream; when that browser leaves,
its streams are cancelled with an id-less `{"op": "cancel", "stream": "sN"}`.
The session lives 60 s past the last browser's departure, cancelled by a rejoin.

- Reads, allowed by the ticket alone: `list`, `inspect` (container, image,
  volume, network; environment values shown as `•••` everywhere in the reply,
  including the raw `spec`), `images`, `volumes`, `networks` (with `used_by`),
  and the streams `events` and `stats`. `logs` (tail up to 5000, optional
  follow stream capped at 1 MiB/s with `{"dropped": n}` markers) and `df` are
  task actions on the task path, so they also need the host's mode and
  allowlist to permit `container_logs` and `docker_disk_usage`. The server
  forwards `logs` only for an admin of the host whose socket is unlocked.
- Mutations (`start`, `stop`, `restart`, `kill`, `pause`, `unpause`, `remove`,
  `pull`, `recreate`, `update`, `prune`, `remove_image`, `remove_volume`,
  `remove_network`, `compose_up`, `compose_down`) and `inspect` with
  `reveal_env: true` need `"auth": {"ts", "nonce", "sig"}`: the server's task key
  signing

  ```
  json.dumps({"sid", "agent": <sha256 of the agent token>, "op", "args", "ts", "nonce", "v": 1}, sort_keys=True)
  ```

  where `ts` is integer unix seconds (refused beyond 60 s), the nonce is
  single-use per session, and for `reveal_env` the args are
  `{"kind", "ref"}`. A mutation then passes the same gates as a task: monitor
  mode refuses it, and it runs through `executor.execute_action` under its task
  action name (`restart_container`, `image_prune`, `docker_compose_up`, ...), so
  the host's allowlist applies. `kill` and `pause` are gated as
  `stop_container`, `unpause` as `start_container`. A bad reveal claim keeps the values masked.
- The server signs a mutation only for someone who may run tasks on the host, and whose
  socket was unlocked with a second-factor code in the last 15 minutes. It never forwards `remove`,
  `remove_volume` or `prune` of volumes: those are high-risk, so they stay tasks with
  their one-minute hold.
- Names travel as URL segments: no whitespace, no `.` or `..` segments, and `/`
  only in image references.

### Remote control with RustDesk (`rustdesk`, 2027.1)

An agent advertises `rustdesk` when its own `agent.yml` turned it on. The server then
sends a wake ticket of kind `rustdesk` with `rd_id`, `rd_relay`, `rd_key` (the relay's
public key), `rd_by` (the technician) and `rd_password_sealed`: the one-time password
in a libsodium sealed box to the agent's Ed25519 key converted to Curve25519, in
base64. The ticket is signed but not secret, and relays carry it.

No WebSocket is opened. The agent reports to
`POST /api/v1/agent/rustdesk/sessions/<sid>/state/` with `{"state", "reason"}`, where
`state` is `consented`, `refused`, `connected`, `ended`, `failed` or `running`. The
answer is `{"state"}`, the state the server holds. `running` changes nothing and is
sent every 5 seconds: an agent must stop the session when the answer is `ended`,
`refused`, `expired` or `failed`, when it is any 4xx but 429, and when no answer came
for 60 seconds. The server ends a session whose agent was silent for 3 minutes.

### Live log tails (`log_tail`, 2027.1)

An agent advertises `log_tail` while `log_ship` is on (the default), and polls
the wake endpoint for it. The server may then open a remote session of kind
`logtail` through the usual wake ticket, one per browser: at most 5 on a host
(the agent refuses a sixth) and 20 for one user. Tails and other sessions are
counted apart.

Frames are JSON text, one object each. The server sends one request:
`{"op": "start", "source", "stream", "min_severity", "grep"}`, where `source` is
`journald`, `syslog`, `eventlog` or `container`, `min_severity` is a syslog
number or null, and `stream` and `grep` hold at most 200 characters. `grep` is
plain text, matched without regard to case. The agent answers `{"ok": true}`, or
`{"ok": false, "error": <code>}` and ends. Then it sends:

- `{"lines": [...]}`: at most 100 entries in the shape log shipping uses. The
  first holds up to 20 lines from just before the start.
- `{"dropped": n}`: lines left out because they came faster than 200 a second,
  or 1 MiB a second.
- `{"done": <code>}`: the last frame. A tail ends by itself after 30 minutes.

The same files and channels may be read as for log shipping
(`docs/AGENT-PRIVILEGES.md`). The server redacts every line as it does stored
ones, keeps none, and checks once a minute that the user is still signed in and still has
`logs:tail` at the host's site.

## 5. Expression language

A step's `when:` guard is a small Python-style expression the agent evaluates
at run time against its own context; the server validates the same grammar when
a definition is saved, so a broken predicate is rejected before it is ever
signed. Both sides ship byte-identical copies of the module
(`server/apps/tasks/expression.py`, `agent/vigil_agent/expression.py`).

The rules, restated from that module's docstring:

- No function calls. `len()`, `str()`, `int()`, anything custom — nothing. The
  grammar is comparison plus boolean composition over dotted names and literals.
- No attribute writes, no augmented assignment, no comprehensions, no
  subscripts, no lambdas, no f-strings.
- A tuple literal belongs on the right of `in` / `not in`, not anywhere else.
  The whitelist rejects it in every position that needs more than a bare
  comparison operand, so `1 in (1, 2)[0]` is refused as a subscript. List
  literals are accepted as an `in` container too.
- Dotted name access (`agent.os`) is allowed; bracket access (`agent["os"]`) is
  not.
- Ordering comparisons (`<`, `<=`, `>`, `>=`) exist for numbers only. If either
  side is not an `int`/`float` — a string, a bool, or a missing value — the
  comparison is **False**, never an error and never a TypeError. Version
  comparisons belong in hunt params (`version_lt`, …), not expressions.
- `steps` reads an earlier step: exactly `steps.<id>.status` or
  `steps.<id>.result.<field>` — the one root allowed three levels deep. Any
  other shape under `steps` is refused at save time by the step-reference check
  (`referenced_steps`), because a bare `steps.x` resolves to a dict and would
  make every comparison quietly false.

Context roots are `agent`, `inputs`, `host` and `steps`; any other bare name is
an error. Dotted chains are capped at two levels under `agent`, `inputs` and
`host`, three under `steps`. Underscore-prefixed attributes are refused outright,
which keeps `agent.__class__`-style probing out of the grammar.

Missing keys resolve to `None`, so a predicate never raises over a context the
agent has not filled in yet — `agent.os == "linux"` on an agent that reported no
OS is simply False, `inputs.nope == None` is True, and `None in (...)` is False
while `None not in (...)` is True. An untestable membership (`7 in host.count`)
is likewise just False. Booleans are numbers for equality (`agent.flag == 1`
holds when the value is `true`) but never for ordering.

## 6. Conformance

Two vector files, both checked in under `protocol/conformance/`, each run by
both sides:

- **`expressions.json`** — `{"cases": [...]}`, each case one of:
  - `{"name", "expr", "context", "result"}`: `evaluate(expr, context)` must
    return exactly `result`. The same `context` object is a dict keyed by the
    roots.
  - `{"name", "expr", "error": true}`: `validate(expr)` must raise `ExprError`.
    No context is needed — validation never resolves a name.
  - `{"name", "expr", "steps_shape_error": true}`: `validate` accepts it, and
    the step-reference check (`referenced_steps`) must refuse it. These pin the
    `steps` shapes that only the spec-validation layer rejects.

  Case names say what they pin (`ordering_against_string_is_false_not_error`,
  `missing_name_compares_equal_to_none`, …), so a failure reads as a sentence.

- **`signing.json`** — `seed_b64` / `public_key_b64` (a test key that signs
  nothing real), the `agent_token` the v2 cases bind to, and `cases`:
  - `{"name", "version": 1, "task": {"id", "host_id", "action", "params",
    "nonce", "ttl_seconds"}, "canonical", "signature_b64"}`
  - `{"name", "version": 2, "task": {...}, "dispatched_at", "agent_token",
    "canonical", "signature_b64"}`

  `canonical` is the exact JSON text that gets signed, so a change in key
  ordering, separators or non-ASCII escaping fails on the string before it ever
  reaches Ed25519. The signature itself need not be checked by hand: Ed25519 is
  deterministic, so a signer that reproduces `canonical` reproduces
  `signature_b64`.

  `signing.json` also carries a **`pq`** section (pq.3): `info` and `context`, the
  two ASCII labels of the derivation and of the task payload kind, `case` naming one
  v2 case above, and `public_key_b64` / `signature_b64` — the ML-DSA-65 key that
  `seed_b64` derives and one hedged signature over that case's `canonical` bytes.
  `contexts` lists all six payload kinds by name, so a third-party implementation
  checks the names of the ones it has nothing pinned for as well.
  Both sides check it: the derived public key byte for byte, and the stored
  signature by verification only (a regenerated one differs by design). It exists so
  a third-party implementation can prove its HKDF label and its key decoding against
  something fixed; regenerate it with `scripts/gen-pq-conformance.py`, never from
  inside a test. That script refuses to write the file when either implementation's
  context names, or one of its two document `type` markers, has moved: a name that
  only one side changed is invisible to every check where both sides ask the same
  question with the same wrong answer.

The two runners are `server/apps/tasks/test_conformance.py` (against
`apps.tasks.expression`, `vigil.signing.sign_task` / `sign_task_v2`, and the
`pq` section against `vigil.pqsign`) and `agent/tests/test_conformance.py`
(against `vigil_agent.expression` and
`vigil_agent.verify.verify_task_signature`, including that flipping any signed
field — the action, one params value, the nonce, the TTL, and for v2 the
dispatch time — breaks verification, and that a v1 envelope is refused by an
agent advertising v2). A change to signing or to the expression language changes
the vectors in the same commit — if a vector has to move, the protocol moved,
and this page moves with it.
