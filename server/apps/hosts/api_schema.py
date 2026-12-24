"""OpenAPI shapes of the core host endpoints (sprint M5).

Documentation only: the views build their responses by hand, and these
serializers describe what they return so the schema has real types. Nothing
validates or renders through them.
"""
from rest_framework import serializers


class HostsHostSerializer(serializers.Serializer):
    """One host as ``HostSerializer`` renders it.

    ``site``/``site_name`` come from the serializer context: a read with no
    context, or a Community build without the sites app, reports null and "".
    """

    windows_updates = serializers.DictField(
        allow_null=True,
        help_text="The agent's last count of what is missing — pending, critical, "
                  "important, reboot_required. Null means it never counted, which "
                  "is not the same as zero.")
    windows_updates_at = serializers.DateTimeField(allow_null=True)
    security_posture = serializers.DictField(
        allow_null=True,
        help_text="Antivirus, disk encryption and local administrators as the "
                  "agent last probed them (av, encryption, local_admins). Null "
                  "means never reported, which is neither compliant nor failed.")
    security_posture_at = serializers.DateTimeField(
        allow_null=True,
        help_text="When the last usable posture section arrived.")
    storage_health = serializers.DictField(
        allow_null=True,
        help_text="SMART state per disk (devices) and RAID state per array (arrays). A "
                  "disk's passed is null when nobody could ask it. Null means never reported.")
    storage_health_at = serializers.DateTimeField(allow_null=True)
    container_engines = serializers.ListField(
        child=serializers.DictField(), allow_null=True,
        help_text="Engines the agent found; null until an agent reports.")
    id = serializers.CharField()
    hostname = serializers.CharField()
    os = serializers.CharField()
    kernel = serializers.CharField()
    ip_address = serializers.CharField(allow_null=True)
    status = serializers.CharField(help_text="pending, online, offline or rejected.")
    mode = serializers.CharField(help_text="monitor, managed or full_control.")
    tags = serializers.ListField(child=serializers.CharField())
    agent_version = serializers.CharField()
    agent_allowlist = serializers.ListField(
        child=serializers.CharField(), allow_null=True,
        help_text="The actions the agent will run, as it last reported them. "
                  "Null is unknown — not the same as refusing.")
    agent_allow_reprovision = serializers.BooleanField()
    agent_runs_as_root = serializers.BooleanField(
        allow_null=True, help_text="Null until the agent reports it.")
    agent_update = serializers.DictField(
        allow_null=True,
        help_text="How the agent's last self-update ended, as it reported: state "
                  "(confirmed, rolled_back or not_applied), from_version, to_version, "
                  "running, reason and at. Null when it has reported none.")
    agent_outdated = serializers.BooleanField(
        help_text="True when agent_version is behind the agent this server ships.")
    agent_supported = serializers.BooleanField(
        help_text="False when the reported agent sits below the supported-agent "
                  "window this server release declares, or never reported a "
                  "version at all (issue #67). Below-window agents keep working; "
                  "the UI flags them.")
    live_logs = serializers.BooleanField(
        help_text="True when this host's agent can follow a log live.")
    agent_key_id = serializers.CharField(
        help_text='This host\'s Ed25519 key id — first 16 hex of its public key. '
                  '"" until a new enough agent enrols one (issue #66).')
    agent_key_registered_at = serializers.DateTimeField(
        allow_null=True,
        help_text="When that key arrived. Null while the host has none.")
    agent_key_rotation_due = serializers.BooleanField(
        help_text="True while the server is waiting for the agent to replace its key.")
    agent_key_enrol_open = serializers.BooleanField(
        help_text="True while the host's next signed check-in may store its first key.")
    reboot_required = serializers.BooleanField()
    last_checkin = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()
    depends_on = serializers.UUIDField(
        allow_null=True, help_text="The host this one sits behind, or null.")
    site = serializers.CharField(allow_null=True, help_text="Owning site id.")
    site_name = serializers.CharField()
    pinned = serializers.BooleanField(
        help_text="True when the requesting user pinned this host (GitHub #81); "
                  "a payload rendered with no request context reports false.")

    #: Only the single-host read answers this; the list leaves it out.
    #: Free-form on purpose: it mirrors what the lock.1b agent reported.
    lost_mode = serializers.DictField(
        required=False, allow_null=True,
        help_text="Lost-device state for the drawer banner: locked, locked_at, "
                  "skipped_users (accounts the lock left enabled), wipe_pending "
                  "(a request awaiting a second admin) and wipe_request "
                  "({id, requester, expires_at} for that request, or null).")
    #: Single-host read only, like lost_mode: the drawer picks its
    #: lost-device controls from these (lock.1c).
    agent_features = serializers.ListField(
        child=serializers.CharField(), required=False,
        help_text="Feature strings the agent advertised at check-in, e.g. device_lock.")
    agent_allow_device_lock = serializers.BooleanField(
        required=False,
        help_text="Whether this host's agent accepts device lock and unlock (agent.yml).")
    agent_allow_device_wipe = serializers.BooleanField(
        required=False,
        help_text="Whether this host's agent accepts a remote wipe (agent.yml).")
    agent_key_manage = serializers.BooleanField(
        required=False,
        help_text="True when this user may renew, revoke or allow this host's signing key.")
    lost_device_permissions = serializers.DictField(
        child=serializers.BooleanField(), required=False,
        help_text="What the requesting user may do from the lost-device controls, "
                  "by the endpoints' own checks: drive (lock and unlock), wipe "
                  "(request a wipe) and approve (approve another admin's pending wipe).")


class HostsDeletedSerializer(serializers.Serializer):
    deleted = serializers.CharField(help_text="The hostname that was removed.")


class HostsAgentVersionRowSerializer(serializers.Serializer):
    version = serializers.CharField(
        allow_blank=True, help_text='The agent version the hosts report; "" means unknown.')
    hosts = serializers.IntegerField()
    current = serializers.BooleanField(
        help_text="True when this is the version the server ships.")
    outdated = serializers.BooleanField(
        help_text="True only when the version is provably behind the server's.")


class HostsAgentUpdateCountsSerializer(serializers.Serializer):
    confirmed = serializers.IntegerField()
    rolled_back = serializers.IntegerField()
    not_applied = serializers.IntegerField()


class HostsRolledBackRowSerializer(serializers.Serializer):
    host_id = serializers.CharField()
    hostname = serializers.CharField()
    from_version = serializers.CharField(allow_blank=True)
    to_version = serializers.CharField(allow_blank=True)
    reason = serializers.CharField(allow_blank=True)
    at = serializers.CharField(allow_null=True, help_text="When the agent reported it.")


class HostsAgentVersionsSerializer(serializers.Serializer):
    """The version-drift report: approved hosts only, self-updates from the last 30 days."""

    expected = serializers.CharField(
        allow_blank=True, help_text="The agent version this server ships; empty when unknown.")
    total = serializers.IntegerField(help_text="Approved hosts in scope.")
    versions = HostsAgentVersionRowSerializer(many=True)
    outdated_hosts = serializers.IntegerField()
    updates = HostsAgentUpdateCountsSerializer()
    rolled_back = HostsRolledBackRowSerializer(many=True, help_text="Newest first, at most 50.")


class HostsDeviceSerializer(serializers.Serializer):
    """One unmanaged device as ``UnmanagedDeviceSerializer`` renders it."""

    id = serializers.CharField()
    name = serializers.CharField()
    device_type = serializers.CharField()
    device_type_label = serializers.CharField(
        help_text="The human name of the type, e.g. 'Access Point'.")
    ip_address = serializers.CharField(allow_null=True)
    mac_address = serializers.CharField()
    vendor = serializers.CharField()
    location = serializers.CharField()
    serial = serializers.CharField()
    warranty_end = serializers.DateField(allow_null=True)
    owner = serializers.CharField()
    extra = serializers.DictField(child=serializers.CharField(),
                                  help_text='Free-form facts, as {"Rack": "B4"}.')
    notes = serializers.CharField()
    check_state = serializers.CharField(
        allow_null=True, required=False,
        help_text="What the device's checks last said: 'up' when every enabled "
                  "check's latest result was ok, 'down' when any was not, and "
                  "null when the device has no checks or none has ever reported. "
                  "Read-only.")
    can_edit_checks = serializers.BooleanField(
        required=False,
        help_text="Whether this user may add, change or delete the device's "
                  "checks — an admin with the device in their write scope. The "
                  "page offers only what it shows as true.")
    site_id = serializers.CharField(
        allow_null=True,
        help_text="The site the device is filed in; set by the view from the "
                  "caller's write scope, never taken from a PATCH body.")
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class HostsDeviceWriteSerializer(serializers.Serializer):
    """The body ``UnmanagedDeviceSerializer`` validates on create and PATCH.

    Every field is optional here because a PATCH of one key is valid; ``name``
    is still required to be non-blank whenever it is sent, and an omitted
    ``device_type`` becomes ``other``.
    """

    name = serializers.CharField(required=False)
    device_type = serializers.CharField(required=False)
    ip_address = serializers.CharField(required=False, allow_null=True)
    mac_address = serializers.CharField(required=False)
    vendor = serializers.CharField(required=False)
    location = serializers.CharField(required=False)
    serial = serializers.CharField(required=False)
    warranty_end = serializers.DateField(required=False, allow_null=True)
    owner = serializers.CharField(required=False)
    extra = serializers.DictField(child=serializers.CharField(), required=False,
                                  help_text="At most 50 named facts, each name "
                                            "60 characters and each value 300.")
    notes = serializers.CharField(required=False)


class HostsLifecycleSerializer(serializers.Serializer):
    """One host's asset record, as ``HostLifecycleSerializer`` renders it.

    A host nobody has recorded anything for answers with the defaults."""

    host = serializers.CharField()
    serial = serializers.CharField(
        help_text="``HostInventory.service_tag`` — what the agent reported, read "
                  "through for display. Empty when the inventory has none, and "
                  "never stored on the lifecycle record.")
    purchase_date = serializers.DateField(allow_null=True)
    warranty_end = serializers.DateField(allow_null=True)
    warranty_provider = serializers.CharField(
        help_text="'manual', a vendor, 'other', or empty when nothing has "
                  "filled the warranty date yet.")
    assigned_user = serializers.CharField()
    state = serializers.CharField()
    state_label = serializers.CharField(help_text="The human name of the state.")
    notes = serializers.CharField()
    warranty_checked_at = serializers.DateTimeField(
        allow_null=True, help_text="When the vendor lookup last answered; "
                                   "null until a check has run.")
    warranty_status = serializers.CharField(
        help_text="What the vendor lookup last said: ok, not_found, error or "
                  "unsupported; empty until a check has run.")
    updated_at = serializers.DateTimeField(
        allow_null=True, help_text="Null until somebody saves the record.")


class HostsWarrantyRefreshQueuedSerializer(serializers.Serializer):
    """The 202 of the lifecycle refresh: queued, not answered. The task
    writes the vendor's reply into the record some seconds later."""

    queued = serializers.BooleanField()
    task_id = serializers.CharField()


class HostsLifecycleWriteSerializer(serializers.Serializer):
    """The PUT body. A key left out keeps the value it has; null clears a date.

    ``state`` and ``warranty_provider`` are checked against their fixed lists,
    so a name outside one is refused rather than stored."""

    purchase_date = serializers.DateField(required=False, allow_null=True)
    warranty_end = serializers.DateField(required=False, allow_null=True)
    warranty_provider = serializers.CharField(
        required=False, help_text="One of: manual, dell, lenovo, hp, apple, "
                                  "framework, microsoft, other. Left empty with a "
                                  "warranty date, it becomes manual.")
    assigned_user = serializers.CharField(required=False)
    state = serializers.CharField(required=False,
                                  help_text="One of: in_stock, deployed, retiring, retired.")
    notes = serializers.CharField(required=False)


class HostsValidationErrorSerializer(serializers.Serializer):
    """DRF's field errors: a key per rejected field with its messages.

    The keys are whichever fields went wrong, so this declares none, and the
    schema shows a free-form object rather than a wrong field."""

    def get_fields(self):
        return {}


class HostsAdConfigSerializer(serializers.Serializer):
    """The AD import settings. The bind password is never returned — only
    whether one is stored."""

    ldap_url = serializers.CharField()
    bind_dn = serializers.CharField()
    base_dn = serializers.CharField()
    computer_ou = serializers.CharField()
    enabled = serializers.BooleanField()
    last_sync = serializers.DateTimeField(allow_null=True)
    last_sync_status = serializers.CharField()
    has_password = serializers.BooleanField()


class HostsAdConfigWriteSerializer(serializers.Serializer):
    """The upsert body. A field absent from it is stored as ""; the settings
    row itself is created on the first POST."""

    ldap_url = serializers.CharField(required=False, help_text="Kept to 512 characters.")
    bind_dn = serializers.CharField(required=False, help_text="Kept to 512 characters.")
    base_dn = serializers.CharField(required=False, help_text="Kept to 512 characters.")
    computer_ou = serializers.CharField(required=False, help_text="Kept to 512 characters.")
    enabled = serializers.BooleanField(
        required=False, help_text="Absent means False: the import runs only when set.")
    #: An empty or null password leaves the stored one alone; anything else
    #: replaces it, encrypted at rest.
    bind_password = serializers.CharField(required=False, allow_null=True)


class HostsAdConfigSavedSerializer(serializers.Serializer):
    ok = serializers.BooleanField()


class HostsAdSyncQueuedSerializer(serializers.Serializer):
    """The Celery path: the import runs in a worker."""

    queued = serializers.BooleanField()
    task_id = serializers.CharField()


class HostsAdSyncInlineSerializer(serializers.Serializer):
    """No broker: the import ran in the request."""

    queued = serializers.BooleanField()
    #: ``import_ad_computers``' summary — created, updated, errors, and an
    #: ``error`` key naming why when the run was refused outright.
    result = serializers.DictField()


class HostsTagsWriteSerializer(serializers.Serializer):
    """The complete replacement tag set; a tag absent from it is removed."""

    #: Not a validated list of strings here: the view refuses a body that is
    #: not a list with its own 400, and drops anything else per entry.
    tags = serializers.ListField(child=serializers.CharField())


class HostsDependsOnWriteSerializer(serializers.Serializer):
    """The host this one depends on, or null to clear it."""

    depends_on = serializers.UUIDField(allow_null=True)


class HostsTotpSerializer(serializers.Serializer):
    """The second factor the gate consumes; nothing else in the body is read."""

    totp = serializers.CharField(
        required=False,
        help_text="The current 6-digit code, or a one-time `wa_…` key token "
                  "from a WebAuthn assertion.")


class HostsBulkApproveSerializer(serializers.Serializer):
    """A batch approve: up to 500 pending host ids behind one TOTP check."""

    host_ids = serializers.ListField(
        child=serializers.CharField(),
        help_text="1-500 pending host ids; more than 500 is refused as a whole.")
    totp_code = serializers.CharField(
        required=False,
        help_text="The current 6-digit code, or a one-time `wa_…` key token.")


class HostsBulkApproveResultSerializer(serializers.Serializer):
    """What came in, and what did not."""

    approved = serializers.ListField(
        child=serializers.DictField(child=serializers.CharField()))
    skipped = serializers.ListField(
        child=serializers.DictField(child=serializers.CharField()))


class HostsTaskQueuedSerializer(serializers.Serializer):
    status = serializers.CharField(help_text='"queued" or "already_queued".')
    task_id = serializers.CharField()


class HostsWakeViaSerializer(serializers.Serializer):
    host_id = serializers.CharField()
    hostname = serializers.CharField(help_text="The peer that will send the packet.")
    task_id = serializers.CharField()


class HostsWakeSerializer(serializers.Serializer):
    """The outcome of a Wake request. ``status`` is ``sent`` when at least one
    peer took the packet and ``no_peer`` when nothing could send it; on
    ``no_peer`` ``reason`` carries the machine code and ``message`` the operator
    sentence, and ``via`` is empty."""

    status = serializers.CharField(help_text='"sent" or "no_peer".')
    reason = serializers.CharField(
        allow_null=True, required=False,
        help_text="no_mac, no_subnet, no_wol_agent or no_shared_subnet; null when sent.")
    message = serializers.CharField()
    via = serializers.ListField(child=HostsWakeViaSerializer(), allow_empty=True)
    watch_minutes = serializers.IntegerField(
        allow_null=True, required=False,
        help_text="How long to watch for a check-in after a successful send.")


class HostsErrorSerializer(serializers.Serializer):
    """The hand-built refusal these views speak: ``error`` with one sentence.

    DRF's own denials answer with ``detail`` instead, so both keys are here and
    each is optional — this is the shape of every 4xx in these views.
    """

    error = serializers.CharField(required=False)
    detail = serializers.CharField(required=False)


class HostsTaskSerializer(serializers.Serializer):
    """A task handed to an agent at check-in. ``sig_v`` appears only for an
    agent that advertised the ``signed_v2`` feature and ``sig_pq`` only for one
    that advertised ``signed_pq`` as well; ``created_at`` is kept for agents too
    old for ``dispatched_at``, which is what a current agent times its TTL
    from."""

    id = serializers.CharField()
    host_id = serializers.CharField()
    action = serializers.CharField()
    params = serializers.DictField()
    nonce = serializers.CharField()
    signature = serializers.CharField()
    sig_v = serializers.IntegerField(required=False)
    sig_pq = serializers.CharField(
        required=False, allow_null=True,
        help_text="ML-DSA-65 over the same canonical bytes as `signature`, for an "
                  "agent that advertised `signed_pq`. Null when this server has no "
                  "task-signing key to sign with.")
    ttl_seconds = serializers.IntegerField()
    dispatched_at = serializers.DateTimeField()
    created_at = serializers.DateTimeField()


class HostsKeyRotationSerializer(serializers.Serializer):
    """The next signing key and the active key's signature introducing it —
    present in a check-in response only while a rotation is under way. The PQ
    halves carry along, signed by the current PQ key, so one rotation moves both."""

    next = serializers.CharField()
    sig = serializers.CharField()
    next_pq = serializers.CharField(
        required=False,
        help_text="The ML-DSA-65 public key derived from the next Ed25519 seed — "
                  "a rotation always moves both keys together.")
    next_pq_sig = serializers.CharField(
        required=False,
        help_text="`next_pq`, signed by the current PQ key over the rotation payload "
                  "that names both next keys.")


class HostsPqKeySerializer(serializers.Serializer):
    """The server's post-quantum public key and the Ed25519 signature binding it
    to the task-signing key the agent pinned. Only for an agent that advertised
    ``signed_pq``."""

    pq = serializers.CharField()
    sig = serializers.CharField()


class HostsAgentSupportSerializer(serializers.Serializer):
    """The supported-agent window the server declares (issue #67), and where
    this agent sits in it. Below ``minimum`` an agent is flagged — it keeps
    working; the window refuses no task."""

    minimum = serializers.CharField(allow_blank=True,
                                    help_text="Lowest supported agent version, inclusive. "
                                              "Empty when no window is declared.")
    current = serializers.CharField(allow_blank=True,
                                    help_text="The agent version this server ships.")
    supported = serializers.BooleanField()


class HostsCheckinSerializer(serializers.Serializer):
    """What an approved agent gets back: the task-signing key, its tasks, the
    signed fallback relay list, and the digest of the software list the server
    holds (empty when it holds none)."""

    status = serializers.CharField()
    public_key = serializers.CharField()
    key_rotation = HostsKeyRotationSerializer(required=False)
    public_key_pq = HostsPqKeySerializer(
        required=False,
        help_text="Absent unless the agent advertised `signed_pq`: this server's "
                  "ML-DSA-65 key with the Ed25519 signature that binds it to "
                  "`public_key`.")
    tasks = HostsTaskSerializer(many=True)
    relays = serializers.ListField(child=serializers.CharField(),
                                   help_text="Fallback relay URLs, in priority order.")
    direct = serializers.BooleanField(help_text="Whether the dashboard itself still takes agents.")
    relays_issued = serializers.IntegerField()
    relays_sig = serializers.CharField()
    agent_key = serializers.DictField(
        required=False,
        help_text="Only for an agent that advertised `agent_key`: which signing key "
                  "the server holds for it, signed for this agent. See the wire "
                  "protocol, \"Request signing\".")
    auth = serializers.CharField(
        required=False,
        help_text="`token-only` when an unsigned check-in was given nothing but the "
                  "agent upgrade (VIGIL_AGENT_LEGACY_BEARER).")
    relays_sig_pq = serializers.CharField(
        required=False,
        help_text="Absent unless the agent advertised `signed_pq`: ML-DSA-65 over "
                  "the same canonical bytes as `relays_sig`, under context "
                  "`vigil-relays-v1`. A poller's device-check list and discovery "
                  "scan carry the matching `checks_sig_pq` / `scan_sig_pq`, which "
                  "are not part of this serializer because those two keys appear "
                  "only for a poller.")
    software_digest = serializers.CharField(allow_blank=True)
    agent_support = HostsAgentSupportSerializer(required=False)
    # apps.logs (logs.1): present only when the agent advertised "log_ship".
    # One entry per rule for this host (a line ships when any one admits it),
    # and its own last cursors.
    log_ship = serializers.DictField(
        required=False,
        help_text="{"
                  '"rules": [{"sources": [...], "streams": [...], '
                  '"min_severity": 0-7, "exclude_patterns": [...]}], '
                  '"max_lines_per_minute": n}')
    log_cursors = serializers.DictField(
        child=serializers.CharField(), required=False,
        help_text="Per-source resume cursors the server last stored.")


class HostsCheckinBodySerializer(serializers.Serializer):
    """The check-in body. Every field is optional — an agent too old to report
    one simply omits it, and the server keeps what it already knew."""

    hostname = serializers.CharField(required=False)
    os = serializers.CharField(required=False)
    kernel = serializers.CharField(required=False)
    machine_id = serializers.CharField(required=False)
    mode = serializers.CharField(required=False)
    vigil_version = serializers.CharField(required=False)
    key_ack = serializers.CharField(required=False)
    # This agent's Ed25519 key (issue #66). Sent on every check-in; the server
    # stores it only while this host may still enrol a first key.
    public_key = serializers.CharField(required=False,
                                       help_text="Standard base64 of the raw 32-byte "
                                                 "Ed25519 public key.")
    key_id = serializers.CharField(required=False,
                                   help_text="First 16 hex of SHA-256 over those bytes.")
    next_key = serializers.DictField(
        required=False,
        help_text="`public_key` and `proof` of a new key, when the server asked for one.")
    allowlist = serializers.ListField(child=serializers.CharField(), required=False)
    allow_reprovision = serializers.BooleanField(required=False)
    allow_remote_shell = serializers.BooleanField(required=False)
    allow_remote_desktop = serializers.BooleanField(required=False)
    runs_as_root = serializers.BooleanField(required=False)
    features = serializers.ListField(child=serializers.CharField(), required=False)
    features_more = serializers.ListField(
        child=serializers.CharField(), required=False,
        help_text="The features past the first 20, which is all older servers accept.")
    reboot_required = serializers.BooleanField(required=False)
    agent_update = serializers.DictField(
        required=False,
        help_text="How a self-update ended, sent until one check-in carrying it "
                  "succeeds: state (confirmed, rolled_back or not_applied), "
                  "from_version, to_version, running and reason.")
    tags = serializers.ListField(child=serializers.CharField(), required=False,
                                 help_text="Namespaced under agent:* on the way in.")
    inventory = serializers.DictField(required=False)
    software = serializers.DictField(required=False)
    windows_updates = serializers.DictField(required=False)
    storage_health = serializers.DictField(
        required=False,
        help_text="Disk health snapshot, sent about hourly. Leaving it out keeps the last one.")
    security_posture = serializers.DictField(
        required=False,
        help_text="Hourly posture snapshot; sections an agent omits keep the "
                  "value the server already has.")
    windows_update_list = serializers.DictField(required=False)
    container_engines = serializers.ListField(child=serializers.DictField(), required=False)
    docker_containers = serializers.ListField(child=serializers.DictField(), required=False)
    docker_resources = serializers.DictField(required=False)
    network = serializers.DictField(required=False)
    metrics = serializers.ListField(child=serializers.DictField(), required=False)


class HostsRegisterSerializer(serializers.Serializer):
    """An agent enrolling itself. Tags seed the host's own tag list and land
    under ``agent:*``; everything else becomes a field of the new Host."""

    agent_token = serializers.CharField(help_text="16-128 letters, digits, '-' or '_'.")
    hostname = serializers.CharField()
    machine_id = serializers.CharField(required=False)
    os = serializers.CharField(required=False)
    kernel = serializers.CharField(required=False)
    tags = serializers.ListField(child=serializers.CharField(), required=False)
    # The agent's own Ed25519 key (issue #66). Optional: an agent too old to
    # have one sends neither field, and a server too old to store them ignores
    # both. `key_id` is documentation of what the agent derives from the key —
    # register() computes it from the public key rather than trusting the copy.
    public_key = serializers.CharField(required=False,
                                       help_text="Standard base64 of the raw 32-byte "
                                                 "Ed25519 public key.")
    key_id = serializers.CharField(required=False,
                                   help_text="First 16 hex of SHA-256 over those bytes.")
    enroll_key = serializers.CharField(
        required=False,
        help_text="Optional reusable enrollment key (issue #99). Absent or "
                  "empty means the old per-host flow; an invalid one is 403.")


class HostsRegisterResponseSerializer(serializers.Serializer):
    """The host's id and its status — ``pending`` until an admin approves
    it, ``online`` at once under an auto-approve enrollment key; an
    already-known token answers 200 with the same shape."""

    id = serializers.CharField()
    status = serializers.CharField()


class HostsTransportAckSerializer(serializers.Serializer):
    acknowledged = serializers.BooleanField()
    acknowledged_by = serializers.CharField(allow_blank=True,
                                            help_text="Empty while nobody stands behind it.")
    acknowledged_at = serializers.DateTimeField(allow_null=True)
    request_is_secure = serializers.BooleanField(
        help_text="What the caller is talking over right now.")


class HostsTransportAckBodySerializer(serializers.Serializer):
    acknowledged = serializers.BooleanField(
        help_text="true records the acknowledgement as this admin's; false withdraws it.")


class HostsCheckPendingTokenSerializer(serializers.Serializer):
    token = serializers.CharField(help_text="The agent token the wizard wrote into agent.yml.")


class HostsReplacementSerializer(serializers.Serializer):
    """The record this enrolment would move onto — the wizard's honest warning
    that the machine is already known."""

    id = serializers.CharField()
    hostname = serializers.CharField()
    #: The raw model value, not the DRF-rendered string: an agent that reads
    #: this gets a Python datetime in JSON, and JS coerces it either way.
    last_checkin = serializers.JSONField(allow_null=True)


class HostsCheckPendingSerializer(serializers.Serializer):
    """The enrollment wizard's poll. ``waiting`` answers only ``status``, so
    both other fields are optional."""

    status = serializers.CharField(
        help_text="``waiting`` until the host registers, then ``pending`` or ``approved``.")
    host = HostsHostSerializer(required=False,
                               help_text="Absent while the host has not registered yet.")
    replaces = HostsReplacementSerializer(allow_null=True, required=False)


class HostsInventoryRowSerializer(serializers.Serializer):
    """One inventory row. A host whose agent has never reported is still a
    row, with empty fields and ``updated_at`` null."""

    host_id = serializers.CharField()
    hostname = serializers.CharField()
    os = serializers.CharField(allow_blank=True)
    ip_address = serializers.IPAddressField(allow_null=True)
    status = serializers.CharField()
    mode = serializers.CharField()
    tags = serializers.JSONField()
    last_checkin = serializers.DateTimeField(allow_null=True)
    mac_addresses = serializers.DictField()
    ram_total_bytes = serializers.IntegerField(allow_null=True)
    cpu_model = serializers.CharField(allow_blank=True)
    cpu_cores = serializers.IntegerField(allow_null=True)
    service_tag = serializers.CharField(allow_blank=True)
    manufacturer = serializers.CharField(allow_blank=True)
    model_name = serializers.CharField(allow_blank=True)
    os_name = serializers.CharField(allow_blank=True)
    os_version = serializers.CharField(allow_blank=True)
    kernel_version = serializers.CharField(allow_blank=True)
    architecture = serializers.CharField(allow_blank=True)
    uptime_seconds = serializers.IntegerField(allow_null=True)
    last_logged_user = serializers.CharField(allow_blank=True)
    bios_version = serializers.CharField(allow_blank=True)
    bios_date = serializers.CharField(allow_blank=True)
    system_timezone = serializers.CharField(allow_blank=True)
    disks = serializers.ListField(child=serializers.DictField())
    custom_columns = serializers.DictField()
    updated_at = serializers.DateTimeField(allow_null=True)


class HostsInventoryListRowSerializer(HostsInventoryRowSerializer):
    """The row plus the container columns the Inventory page adds."""

    containers = serializers.IntegerField()
    containers_running = serializers.IntegerField()
    containers_outdated = serializers.IntegerField()
    stacks = serializers.ListField(child=serializers.DictField())


class HostsInventoryListSerializer(serializers.Serializer):
    rows = HostsInventoryListRowSerializer(many=True)
    custom_columns = serializers.ListField(
        child=serializers.CharField(),
        help_text="Every collect: column any row in scope carries.")


class HostsTagCountSerializer(serializers.Serializer):
    tag = serializers.CharField()
    host_count = serializers.IntegerField()


class HostsContainerSerializer(serializers.Serializer):
    """One container as an agent last reported it. ``rolled_back``,
    ``previous_image`` and ``outdated`` are computed per host by the view."""

    container_id = serializers.CharField(allow_blank=True)
    name = serializers.CharField()
    image = serializers.CharField(allow_blank=True)
    state = serializers.CharField(allow_blank=True)
    status = serializers.CharField(allow_blank=True)
    stack = serializers.CharField(allow_blank=True)
    service = serializers.CharField(allow_blank=True)
    cpu_percent = serializers.FloatField(allow_null=True)
    mem_usage_bytes = serializers.IntegerField(allow_null=True)
    mem_limit_bytes = serializers.IntegerField(allow_null=True)
    mem_percent = serializers.FloatField(allow_null=True)
    ports = serializers.ListField(child=serializers.DictField())
    image_id = serializers.CharField(allow_blank=True)
    image_digest = serializers.CharField(allow_blank=True)
    restart_policy = serializers.CharField(allow_blank=True)
    config_hash = serializers.CharField(allow_blank=True)
    rolled_back = serializers.CharField(allow_blank=True)
    previous_image = serializers.CharField(allow_blank=True)
    updated_at = serializers.DateTimeField(allow_null=True)
    host = serializers.CharField()
    host_hostname = serializers.CharField()
    outdated = serializers.BooleanField()
    update_policy = serializers.DictField(
        allow_null=True,
        help_text="The auto-update policy covering this container ({name, mode, "
                  "needs_agent}); null when none does.",
    )


class HostsStackSerializer(serializers.Serializer):
    """A compose stack on one host (M11). ``seen_at`` is null for a managed
    stack whose containers have all gone."""

    id = serializers.IntegerField()
    project = serializers.CharField()
    ownership = serializers.CharField()
    config_files = serializers.ListField(child=serializers.CharField())
    working_dir = serializers.CharField(allow_blank=True)
    engine = serializers.CharField(allow_blank=True)
    container_count = serializers.IntegerField()
    running_count = serializers.IntegerField()
    seen_at = serializers.DateTimeField(allow_null=True)


class HostsFieldErrorsSerializer(serializers.Serializer):
    """A refusal that names the field it refused — a tag's ``name``."""

    name = serializers.ListField(child=serializers.CharField())


# ── docker: images, volumes, networks (14.3) ────────────────────────────────


class HostsDockerImageSerializer(serializers.Serializer):
    id = serializers.CharField()
    short_id = serializers.CharField()
    tags = serializers.ListField(child=serializers.CharField())
    digests = serializers.ListField(child=serializers.CharField())
    size = serializers.IntegerField()
    created = serializers.DateTimeField(allow_null=True)
    #: The names of the containers running it — not objects, just the names.
    used_by = serializers.ListField(child=serializers.CharField())
    dangling = serializers.BooleanField()


class HostsVolumeUseSerializer(serializers.Serializer):
    container = serializers.CharField()
    destination = serializers.CharField()
    rw = serializers.BooleanField()


class HostsDockerVolumeSerializer(serializers.Serializer):
    name = serializers.CharField()
    driver = serializers.CharField(allow_blank=True)
    stack = serializers.CharField(allow_blank=True)
    mountpoint = serializers.CharField(allow_blank=True)
    #: The agent's own created string, not a timestamp the server parses.
    created = serializers.CharField(allow_blank=True)
    #: None until a ``docker_disk_usage`` task has read the sizes.
    size = serializers.IntegerField(allow_null=True)
    used_by = HostsVolumeUseSerializer(many=True)


class HostsNetworkContainerSerializer(serializers.Serializer):
    container = serializers.CharField()
    ip = serializers.CharField()
    state = serializers.CharField()


class HostsDockerNetworkSerializer(serializers.Serializer):
    id = serializers.CharField()
    name = serializers.CharField()
    driver = serializers.CharField(allow_blank=True)
    scope = serializers.CharField(allow_blank=True)
    internal = serializers.BooleanField()
    subnets = serializers.ListField(child=serializers.CharField())
    stack = serializers.CharField(allow_blank=True)
    builtin = serializers.BooleanField()
    containers = HostsNetworkContainerSerializer(many=True)


class HostsDockerUsageSerializer(serializers.Serializer):
    images_size = serializers.IntegerField()
    images_reclaimable = serializers.IntegerField()
    containers_size = serializers.IntegerField()
    volumes_size = serializers.IntegerField()
    volumes_reclaimable = serializers.IntegerField()
    build_cache_size = serializers.IntegerField()
    build_cache_reclaimable = serializers.IntegerField()
    build_cache_count = serializers.IntegerField()
    read_at = serializers.DateTimeField()


class HostsDockerSnapshotSerializer(serializers.Serializer):
    snapshot_at = serializers.DateTimeField(allow_null=True)
    usage = HostsDockerUsageSerializer(allow_null=True)
    images = HostsDockerImageSerializer(many=True)
    volumes = HostsDockerVolumeSerializer(many=True)
    networks = HostsDockerNetworkSerializer(many=True)


class HostsDockerHostSummarySerializer(serializers.Serializer):
    id = serializers.CharField()
    hostname = serializers.CharField()
    os = serializers.CharField(allow_blank=True)
    status = serializers.CharField()
    containers = serializers.IntegerField()
    running = serializers.IntegerField()
    engine = serializers.CharField(allow_blank=True)


# ── live container logs (M11) ───────────────────────────────────────────────


class HostsLogTailOpenSerializer(serializers.Serializer):
    tail = serializers.IntegerField(required=False,
                                    help_text="How many lines to ask the agent for.")
    totp = serializers.CharField(required=False, help_text="The 2FA code opening the tail.")


class HostsLogTailRefusalSerializer(serializers.Serializer):
    """``needs_totp`` rides along with the 401 ``detail``: the dialog must stay
    open rather than tell the operator their code was wrong."""

    detail = serializers.CharField(required=False)
    error = serializers.CharField(required=False)
    needs_totp = serializers.BooleanField(required=False)


class HostsLogTailCreatedSerializer(serializers.Serializer):
    session = serializers.CharField()
    task = serializers.CharField()


class HostsLogTailAgentUploadSerializer(serializers.Serializer):
    """What the agent posts to ``/api/v1/agent/log-tail/<id>/``: the lines it
    scraped since its last request."""

    lines = serializers.ListField(child=serializers.CharField())


class HostsLogTailPollSerializer(serializers.Serializer):
    task_state = serializers.CharField(help_text="'gone' when its task no longer exists.")
    initial = serializers.CharField(allow_blank=True,
                                    help_text="The task's whole output; empty until it finishes.")
    #: [[seq, line], …] — the pair is positional, so a list of integers.
    lines = serializers.ListField(child=serializers.IntegerField())
    live = serializers.BooleanField()


# ── search everything (QA-25) ───────────────────────────────────────────────


class HostsSearchResultSerializer(serializers.Serializer):
    #: 'host' rows carry no host_id; container and stack rows do. The subtitle
    #: is a display string — os, IP, severity, "on 2 hosts" — joined by " · ".
    kind = serializers.CharField()
    id = serializers.CharField()
    host_id = serializers.CharField(required=False)
    title = serializers.CharField()
    subtitle = serializers.CharField(allow_blank=True)


class HostsSearchGroupSerializer(serializers.Serializer):
    kind = serializers.CharField()
    label = serializers.CharField()
    results = HostsSearchResultSerializer(many=True)


class HostsSearchSerializer(serializers.Serializer):
    query = serializers.CharField()
    groups = HostsSearchGroupSerializer(many=True)


# ── topology (14.4) ─────────────────────────────────────────────────────────


class HostsTopologySiteSerializer(serializers.Serializer):
    id = serializers.CharField()
    name = serializers.CharField()


class HostsTopologyTagSerializer(serializers.Serializer):
    name = serializers.CharField()
    count = serializers.IntegerField()


class HostsTopologySubnetSerializer(serializers.Serializer):
    cidr = serializers.CharField()
    host_ids = serializers.ListField(child=serializers.CharField())


class HostsTopologyListeningSerializer(serializers.Serializer):
    proto = serializers.CharField(allow_blank=True)
    port = serializers.IntegerField()
    process = serializers.CharField(allow_blank=True)
    public = serializers.BooleanField()


class HostsTopologyFirewallSerializer(serializers.Serializer):
    tool = serializers.CharField(allow_blank=True)
    enabled = serializers.BooleanField(allow_null=True)
    incoming = serializers.CharField(allow_blank=True)
    rules = serializers.IntegerField()
    allows = serializers.ListField(child=serializers.IntegerField())


class HostsTopologyContainerSerializer(serializers.Serializer):
    name = serializers.CharField()
    state = serializers.CharField(allow_blank=True)
    ports = serializers.ListField(child=serializers.CharField())
    published = serializers.ListField(child=serializers.IntegerField())
    networks = serializers.ListField(child=serializers.CharField())


class HostsTopologyStackSerializer(serializers.Serializer):
    #: '' for containers compose did not put in a project.
    name = serializers.CharField(allow_blank=True)
    containers = HostsTopologyContainerSerializer(many=True)


class HostsTopologyExternalSerializer(serializers.Serializer):
    ip = serializers.CharField()
    count = serializers.IntegerField()
    ports = serializers.ListField(child=serializers.IntegerField())


class HostsTopologyHostSerializer(serializers.Serializer):
    id = serializers.CharField()
    hostname = serializers.CharField()
    status = serializers.CharField()
    os = serializers.CharField(allow_blank=True)
    site_id = serializers.CharField(allow_null=True)
    tags = serializers.ListField(child=serializers.CharField())
    ips = serializers.ListField(child=serializers.CharField())
    primary_ip = serializers.CharField(allow_null=True)
    listening = HostsTopologyListeningSerializer(many=True)
    firewall = HostsTopologyFirewallSerializer(allow_null=True)
    stacks = HostsTopologyStackSerializer(many=True)
    external = HostsTopologyExternalSerializer(many=True)
    network_at = serializers.DateTimeField(allow_null=True)
    partial = serializers.BooleanField()


class HostsDeviceCheckLatestSerializer(serializers.Serializer):
    """The newest result of a device check, or null when it has none yet."""

    ok = serializers.BooleanField()
    latency_ms = serializers.FloatField(allow_null=True)
    detail = serializers.CharField()
    time = serializers.DateTimeField()
    extra = serializers.DictField(help_text="Kind-specific values of the newest result, for example an SNMP check's labelled OIDs.")


class HostsDeviceCheckSerializer(serializers.Serializer):
    """One check on a device, as ``device_checks`` renders it."""

    id = serializers.CharField()
    kind = serializers.CharField(help_text="icmp, tcp, http, dns, snmp or ssh.")
    params = serializers.DictField(help_text="Cleaned per kind; unknown keys are dropped.")
    has_community = serializers.BooleanField(
        help_text="Whether an SNMP community is stored. It is never returned.")
    has_auth_password = serializers.BooleanField(
        help_text="SNMPv3 only: whether an auth password is stored. It is never returned.")
    has_priv_password = serializers.BooleanField(
        help_text="SNMPv3 only: whether a privacy password is stored. It is never returned.")
    has_key = serializers.BooleanField(
        help_text="SSH only: whether a private key is stored. It is never returned; the public "
                  "half is params.public_key.")
    interval_seconds = serializers.IntegerField(help_text="30 to 86400 (an SSH check: 900 or more).")
    enabled = serializers.BooleanField()
    poller = serializers.CharField(
        allow_null=True,
        help_text="The host pinned to run this check, or null for any poller of the device's site.")
    created_at = serializers.DateTimeField()
    latest = HostsDeviceCheckLatestSerializer(allow_null=True)


class HostsDeviceCheckWriteSerializer(serializers.Serializer):
    """The body a device check is created or patched with. Every field is optional on PATCH."""

    kind = serializers.CharField(required=False, help_text="icmp, tcp, http, dns, snmp or ssh (Business).")
    params = serializers.DictField(
        required=False,
        help_text="Cleaned per kind; unknown keys are dropped. For SNMP: host, port, oids, "
                  'interfaces and version ("2c", the default, or "3"); an SNMPv3 check also '
                  "has user, auth (sha or sha256) and priv.")
    community = serializers.CharField(
        required=False,
        help_text="SNMP v2c only. Stored encrypted and never returned.")
    auth_password = serializers.CharField(
        required=False,
        help_text="SNMPv3 only. Stored encrypted and never returned.")
    priv_password = serializers.CharField(
        required=False,
        help_text="SNMPv3 only. Stored encrypted and never returned.")
    rotate_key = serializers.BooleanField(
        required=False,
        help_text="SSH only: make a new key pair. The new public key is in params.public_key.")
    interval_seconds = serializers.IntegerField(required=False)
    enabled = serializers.BooleanField(required=False)
    poller = serializers.CharField(
        required=False, allow_null=True,
        help_text="A poller host of the device's site, or null for any.")


class HostsDeviceCheckResultSerializer(serializers.Serializer):
    """One stored result of a device check, newest last."""

    time = serializers.DateTimeField()
    ok = serializers.BooleanField()
    latency_ms = serializers.FloatField(allow_null=True)
    detail = serializers.CharField()


class HostsDeviceCheckInterfaceSerializer(serializers.Serializer):
    """One interface of a device check, at its newest sample in the window.

    ``in_bps``/``out_bps`` are worked out from that sample and the one before
    it; null means there was no usable pair — a first sample, a counter the
    device never reported, or a counter reset.
    """

    time = serializers.DateTimeField()
    index = serializers.IntegerField()
    name = serializers.CharField(allow_blank=True)
    up = serializers.BooleanField(allow_null=True)
    speed_mbps = serializers.IntegerField(allow_null=True)
    in_bps = serializers.IntegerField(allow_null=True)
    out_bps = serializers.IntegerField(allow_null=True)


class HostsDeviceCheckInterfacePointSerializer(serializers.Serializer):
    """One point of one interface's rate series: a sample paired with its predecessor."""

    time = serializers.DateTimeField()
    in_bps = serializers.IntegerField(allow_null=True)
    out_bps = serializers.IntegerField(allow_null=True)


class HostsDeviceCheckInterfaceSeriesSerializer(serializers.Serializer):
    """One interface's rate over the window, oldest first."""

    index = serializers.IntegerField()
    name = serializers.CharField(allow_blank=True)
    series = HostsDeviceCheckInterfacePointSerializer(many=True)


class HostsTopologyDeviceSerializer(serializers.Serializer):
    id = serializers.CharField()
    name = serializers.CharField()
    type = serializers.CharField()
    ip = serializers.CharField()
    site_id = serializers.CharField(allow_null=True)
    check_state = serializers.CharField(allow_null=True)
    poller_id = serializers.CharField(allow_null=True)


class HostsTopologyLinkSerializer(serializers.Serializer):
    #: ('host'|'device', id) — the endpoint's kind is in its prefix.
    source = serializers.CharField()
    target = serializers.CharField()
    ports = serializers.ListField(child=serializers.IntegerField())
    count = serializers.IntegerField()


class HostsTopologySerializer(serializers.Serializer):
    sites = HostsTopologySiteSerializer(many=True)
    tags = HostsTopologyTagSerializer(many=True)
    subnets = HostsTopologySubnetSerializer(many=True)
    hosts = HostsTopologyHostSerializer(many=True)
    devices = HostsTopologyDeviceSerializer(many=True)
    links = HostsTopologyLinkSerializer(many=True)


# ── firewall tab ────────────────────────────────────────────────────────────


class HostsFirewallSerializer(serializers.Serializer):
    """One snapshot. ``enabled`` is tri-state — None means a read that could
    not tell, which is not the same answer as False."""

    tool = serializers.CharField(allow_blank=True)
    supported = serializers.BooleanField()
    enabled = serializers.BooleanField(allow_null=True)
    defaults = serializers.DictField()
    profiles = serializers.ListField()
    rules = serializers.ListField()
    unparsed = serializers.ListField()
    fetched_at = serializers.DateTimeField(allow_null=True)


class HostsFirewallApplySerializer(serializers.Serializer):
    action = serializers.CharField(help_text="One of the five actions the Firewall tab may drive.")
    params = serializers.DictField(required=False)
    totp = serializers.CharField(required=False, help_text="The 2FA code confirming the change.")


class HostsFirewallTaskSerializer(serializers.Serializer):
    task_id = serializers.CharField()
    #: Only a refresh says whether it queued anything; an apply always queues.
    queued = serializers.BooleanField(required=False)


# ── tags ────────────────────────────────────────────────────────────────────


class HostsTagCreateSerializer(serializers.Serializer):
    name = serializers.CharField()
    site_id = serializers.CharField(required=False, allow_null=True, allow_blank=True,
                                    help_text="Omit or empty for a global tag.")
    description = serializers.CharField(required=False, allow_blank=True)


class HostsTagPatchSerializer(serializers.Serializer):
    name = serializers.CharField(required=False)
    description = serializers.CharField(required=False, allow_blank=True)


class HostsTagSerializer(serializers.Serializer):
    id = serializers.IntegerField()
    name = serializers.CharField()
    key = serializers.CharField()
    kind = serializers.CharField()
    description = serializers.CharField(allow_blank=True)
    host_count = serializers.IntegerField()
    editable = serializers.BooleanField()
    site_id = serializers.CharField(allow_null=True)
    #: Whether *this* user may rename or delete it, so the page offers only
    #: what the server will allow.
    can_change = serializers.BooleanField(required=False)


class HostsLockRequestSerializer(serializers.Serializer):
    """Lost-mode lock: the message the agent shows at the login screen, and
    the code the gate consumes."""

    message = serializers.CharField(
        help_text="Shown on the locked device's login screen.")
    totp = serializers.CharField(
        required=False,
        help_text="The current 6-digit code, or a one-time `wa_…` key token.")


class HostsUnlockSerializer(serializers.Serializer):
    """Leaving lost mode takes nothing but the code."""

    totp = serializers.CharField(required=False)


class HostsWipeApprovalSerializer(serializers.Serializer):
    """The wipe request: 2FA plus the hostname typed out as the rebuild
    dialog asks for it — a wrong name is refused before the code is spent."""

    confirm_hostname = serializers.CharField(
        help_text="Exactly the host's hostname; a mismatch costs no code.")
    totp = serializers.CharField(required=False)


class HostsWipeRequestedSerializer(serializers.Serializer):
    status = serializers.CharField(help_text='"pending_approval".')
    approval_id = serializers.CharField(
        help_text="Give this to a second admin: POST wipe/approve/<id>/.")
    expires_at = serializers.CharField(help_text="ISO timestamp, 24 hours out.")



class HostsContainerHistoryDeletedSerializer(serializers.Serializer):
    deleted = serializers.IntegerField(help_text="How many records were deleted.")


class HostsDockerLiveSerializer(serializers.Serializer):
    """Whether a host's Containers page can use the live socket (dx.2)."""
    live = serializers.BooleanField()
    reason = serializers.ChoiceField(choices=["", "offline", "agent_unsupported"])
    can_change = serializers.BooleanField(help_text="Whether you may run tasks on this host.")


class SecurityRequirementSerializer(serializers.Serializer):
    """One site's security requirement (103.2), as the API reads and writes it.

    ``site_id`` null means global: it covers every site without a row of its
    own. ``max_local_admins`` null means no cap. The same serializer documents
    POST and PATCH; PATCH omits what it does not change.
    """

    id = serializers.CharField(read_only=True)
    site_id = serializers.CharField(required=False, allow_null=True, allow_blank=True,
                                    help_text="Omit or null for a global requirement.")
    require_av = serializers.BooleanField(required=False)
    max_signature_age_days = serializers.IntegerField(required=False, min_value=0,
                                                      max_value=3650)
    require_encryption = serializers.BooleanField(required=False)
    max_local_admins = serializers.IntegerField(required=False, allow_null=True,
                                                min_value=0, max_value=100000)
    enabled = serializers.BooleanField(required=False)
    created_at = serializers.DateTimeField(read_only=True)
