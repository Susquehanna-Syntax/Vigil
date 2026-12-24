"""OpenAPI shapes of the core managed-stack endpoints (sprint M5).

Documentation only: the views build their responses by hand, and these
serializers describe what they return so the schema has real types. Nothing
validates or renders through them.
"""

from rest_framework import serializers

# ── the stack row every endpoint returns ────────────────────────────────────


class StacksGitSerializer(serializers.Serializer):
    """The Git source of a stack's compose file — ``git`` is null for a stack
    edited in Vigil."""

    url = serializers.CharField()
    branch = serializers.CharField(allow_blank=True)
    pin = serializers.CharField(
        allow_blank=True, help_text="A commit to hold at; empty tracks the branch."
    )
    path = serializers.CharField(allow_blank=True)
    credential_id = serializers.CharField(allow_null=True)
    commit = serializers.CharField(
        allow_blank=True,
        help_text="The commit of the current revision; empty when its "
        "revision came from somewhere other than a pull.",
    )


class StacksEnvKeySerializer(serializers.Serializer):
    """One .env key, masked: ``set`` says whether a value is stored."""

    key = serializers.CharField()
    set = serializers.BooleanField()


class StacksStackSerializer(serializers.Serializer):
    """One managed stack as ``_row`` builds it.

    ``git`` is null for a stack edited in Vigil; ``host_id``/``hostname`` carry
    the machine it lives on, so the row needs no second lookup."""

    id = serializers.CharField()
    host_id = serializers.CharField()
    hostname = serializers.CharField()
    name = serializers.CharField()
    compose_yaml = serializers.CharField()
    revision = serializers.IntegerField()
    working_dir = serializers.CharField()
    adopted = serializers.BooleanField()
    compose_file = serializers.CharField()
    adopt_report = serializers.DictField(
        help_text="What the adoption agent reported ({match, recreate, …}); {} unless the stack was adopted."
    )
    git = StacksGitSerializer(allow_null=True)
    env = StacksEnvKeySerializer(many=True)
    updated_at = serializers.DateTimeField(allow_null=True)


class StacksStackListSerializer(serializers.Serializer):
    results = StacksStackSerializer(many=True)


# ── requests ────────────────────────────────────────────────────────────────


class StacksEnvEntrySerializer(serializers.Serializer):
    """One .env key on the way in: a new ``value``, or ``keep`` to hold the
    stored secret."""

    key = serializers.CharField()
    value = serializers.CharField(required=False)
    keep = serializers.BooleanField(required=False)


class StacksGitSettingsSerializer(serializers.Serializer):
    """The repository block a create or edit may carry."""

    url = serializers.CharField()
    branch = serializers.CharField(required=False)
    pin = serializers.CharField(required=False, help_text="A commit to hold at.")
    path = serializers.CharField(
        required=False, help_text="Where in the repo the compose file is."
    )
    credential_id = serializers.CharField(required=False, allow_null=True)


class StacksStackCreateSerializer(serializers.Serializer):
    """The POST body. Either ``compose_yaml`` or a ``git`` block is required;
    .env pairs come as ``env_text`` (the whole file) or ``env`` (key by key)."""

    host_id = serializers.CharField()
    name = serializers.CharField(help_text="Lowercase letters, digits, '_' or '-'.")
    compose_yaml = serializers.CharField(required=False)
    env_text = serializers.CharField(
        required=False, help_text="The whole .env file, KEY=value lines."
    )
    env = StacksEnvEntrySerializer(many=True, required=False)
    git = StacksGitSettingsSerializer(required=False)


class StacksStackEditSerializer(serializers.Serializer):
    """The PUT body: a field absent from it is left alone. ``compose_yaml`` is
    refused on a Git stack — that file comes from the repository."""

    compose_yaml = serializers.CharField(required=False)
    env_text = serializers.CharField(required=False)
    env = StacksEnvEntrySerializer(many=True, required=False)
    note = serializers.CharField(required=False)
    git = StacksGitSettingsSerializer(required=False)


class StacksValidateSerializer(serializers.Serializer):
    """The editor's live check. ``compose_yaml`` is the text as typed; a bad
    file is an answer (200 with ``ok`` false), never a failed request."""

    compose_yaml = serializers.CharField(required=False)
    env_keys = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="The .env keys the editor holds, so a reference one of "
        "them satisfies is not reported missing.",
    )


class StacksRevisionNameSerializer(serializers.Serializer):
    name = serializers.CharField(help_text='At most 80 characters; "" clears the name.')


class StacksRevisionsPruneSerializer(serializers.Serializer):
    """Either form; a ``keep`` below 1 or neither key is refused."""

    keep = serializers.IntegerField(
        required=False, help_text="Keep the newest N plus every named revision."
    )
    numbers = serializers.ListField(
        child=serializers.IntegerField(),
        required=False,
        help_text="Delete exactly these revision numbers.",
    )


class StacksTotpSerializer(serializers.Serializer):
    """The second factor the gate consumes; a body carrying only this key is a
    valid reveal/deploy request."""

    totp = serializers.CharField(
        required=False, help_text="The current 6-digit code or a one-time token."
    )


class StacksDeployBodySerializer(StacksTotpSerializer):
    """A deploy's whole body: nothing beyond the confirmation is read. Git
    stacks pull their latest commit before the task is queued."""


class StacksRemoveBodySerializer(StacksTotpSerializer):
    delete_files = serializers.BooleanField(
        required=False,
        help_text="Take the stack's files off the host too; ignored on an adopted stack.",
    )


class StacksAdoptSerializer(StacksTotpSerializer):
    host_id = serializers.CharField()
    project = serializers.CharField(
        help_text="The compose project name as the host reports it."
    )


# ── responses ───────────────────────────────────────────────────────────────


class StacksComposeServiceSerializer(serializers.Serializer):
    """One service of a compose file, as the editor's side panel lists it."""

    name = serializers.CharField()
    image = serializers.CharField(allow_blank=True)
    ports = serializers.ListField(child=serializers.CharField())
    build = serializers.BooleanField()


class StacksProblemSerializer(serializers.Serializer):
    # Not a choice field: two apps' severities would share one named enum.
    severity = serializers.CharField(help_text="``error``, ``warning`` or ``info``.")
    message = serializers.CharField()
    line = serializers.IntegerField(allow_null=True, help_text="From 1; null when it has no one place.")
    column = serializers.IntegerField(allow_null=True)


class StacksComposeDescriptionSerializer(serializers.Serializer):
    """``describe_compose``'s answer, valid or not: on a refusal ``ok`` is
    false, ``error`` the full reason and ``line`` the line it refused (null
    when the refusal names none)."""

    ok = serializers.BooleanField()
    error = serializers.CharField(allow_blank=True)
    line = serializers.IntegerField(allow_null=True)
    services = StacksComposeServiceSerializer(many=True)
    env_refs = serializers.ListField(
        child=serializers.CharField(),
        help_text="Every $VAR/${VAR} reference in the text, sorted.",
    )
    missing_env = serializers.ListField(
        child=serializers.CharField(),
        help_text="Bare references nothing supplies a value for.",
    )
    unused_env = serializers.ListField(
        child=serializers.CharField(),
        help_text="Keys of the .env nothing in the file uses.",
    )
    problems = StacksProblemSerializer(many=True)


class StacksRevisionSerializer(serializers.Serializer):
    """One stored revision. ``env_keys`` are names only — a revision never
    ships its .env."""

    number = serializers.IntegerField()
    name = serializers.CharField(allow_blank=True)
    note = serializers.CharField(allow_blank=True)
    compose_yaml = serializers.CharField()
    git_commit = serializers.CharField(allow_blank=True)
    current = serializers.BooleanField()
    deployed = serializers.BooleanField()
    env_keys = serializers.ListField(child=serializers.CharField())
    env_changed = serializers.ListField(
        child=serializers.CharField(),
        help_text="Keys it shares with the current .env whose value differs.",
    )
    created_by = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()


class StacksRevisionListSerializer(serializers.Serializer):
    results = StacksRevisionSerializer(
        many=True, help_text="The newest fifty revisions."
    )


class StacksPrunedSerializer(serializers.Serializer):
    deleted = serializers.ListField(
        child=serializers.IntegerField(),
        help_text="The numbers deleted, ascending; empty when nothing was "
        "doomed — the current revision and the one last deployed stay.",
    )
    remaining = serializers.IntegerField()


class StacksEnvValueSerializer(serializers.Serializer):
    key = serializers.CharField()
    value = serializers.CharField(allow_blank=True)


class StacksEnvRevealSerializer(serializers.Serializer):
    """The .env in the clear, for an editor that asked for it with a TOTP code."""

    env = StacksEnvValueSerializer(many=True)


class StacksTaskSerializer(serializers.Serializer):
    """The signed task queued for the stack's host, and the run it belongs to."""

    task = serializers.CharField()
    run = serializers.CharField()


class StacksDeploySerializer(StacksTaskSerializer):
    rebuilds = serializers.BooleanField(
        required=False,
        help_text="Only a Git stack says: false means the host's agent is too old to rebuild and "
        "the old image keeps running.",
    )


class StacksAdoptQueuedSerializer(serializers.Serializer):
    ticket = serializers.CharField(
        help_text="The one-time ticket the agent hands the files to."
    )
    task = serializers.CharField()


class StacksAgentHandoverSerializer(serializers.Serializer):
    """What the adoption agent posts: the files it read off the host."""

    project = serializers.CharField()
    compose = serializers.CharField()
    env = serializers.CharField(
        required=False, help_text="The whole .env file as it stands."
    )
    compose_file = serializers.CharField(
        required=False, help_text="Default compose.yaml."
    )
    working_dir = serializers.CharField(
        required=False, help_text="Absolute; refused otherwise."
    )
    hashes = serializers.DictField(
        required=False,
        help_text="Free-form per-service match/recreate report; stored as the "
        "stack's adopt_report, {} when absent.",
    )


class StacksOkSerializer(serializers.Serializer):
    ok = serializers.BooleanField()


class StacksAgentEnvSerializer(serializers.Serializer):
    """A redeemed deploy ticket: the .env for the revision deployed, as text."""

    env = serializers.CharField(help_text="KEY=value lines.")


# ── volume backups (vbk.1, vbk.2) ───────────────────────────────────────────


class _VolumeJobSerializer(serializers.Serializer):
    id = serializers.CharField()
    state = serializers.CharField(help_text="pending, running, success, failed or pruned.")
    created_at = serializers.DateTimeField()
    started_at = serializers.DateTimeField(allow_null=True)
    finished_at = serializers.DateTimeField(allow_null=True)
    error = serializers.CharField(allow_blank=True)
    warning = serializers.CharField(allow_blank=True)


class StacksBackupRowSerializer(_VolumeJobSerializer):
    """One backup of one volume."""

    policy = serializers.CharField()
    volume = serializers.CharField()
    size = serializers.IntegerField(allow_null=True)
    sha256 = serializers.CharField(allow_blank=True)
    object_key = serializers.CharField()


class StacksBackupRestoreRowSerializer(_VolumeJobSerializer):
    """One restore of one backup."""

    backup = serializers.CharField()
    volume = serializers.CharField()
    in_place = serializers.BooleanField()
    target = serializers.CharField(allow_blank=True)
    requested_by = serializers.CharField(allow_blank=True)


class StacksBackupHookSerializer(serializers.Serializer):
    """One command inside one service of the stack. No shell."""

    service = serializers.CharField()
    argv = serializers.ListField(child=serializers.CharField())


class _BackupPolicyFields(serializers.Serializer):
    name = serializers.CharField(allow_blank=True)
    folders = serializers.ListField(child=serializers.CharField(),
                                    help_text="Full paths, when it is not about a stack.")
    volumes = serializers.ListField(child=serializers.CharField(),
                                    help_text="Empty: every volume the stack declares.")
    cron = serializers.CharField()
    retention = serializers.IntegerField(help_text="Good backups to keep of each volume.")
    store = serializers.CharField(allow_null=True,
                                  help_text="Null: the storage Vigil's own backups go to.")
    pre_hook = StacksBackupHookSerializer(allow_null=True)
    post_hook = StacksBackupHookSerializer(allow_null=True)
    stop_services = serializers.BooleanField()
    enabled = serializers.BooleanField()


class StacksBackupPolicySerializer(_BackupPolicyFields):
    """A backup plan: what is backed up on which machine, when and where to."""

    id = serializers.CharField()
    host = serializers.CharField()
    hostname = serializers.CharField()
    stack = serializers.CharField(allow_null=True)
    stack_name = serializers.CharField(allow_blank=True)
    store_name = serializers.CharField(allow_blank=True)
    state = serializers.CharField(help_text="failed, running, ok, waiting or off")
    last_good_at = serializers.DateTimeField(allow_null=True)
    can_back_up = serializers.BooleanField(help_text="The host's agent.yml allows it.")
    last_run = StacksBackupRowSerializer(allow_null=True)


class StacksBackupPolicyWriteSerializer(_BackupPolicyFields):
    """The fields to set; the others keep their value."""

    def get_fields(self):
        fields = super().get_fields()
        for field in fields.values():
            field.required = False
        return fields

    totp = serializers.CharField(required=False)


class StacksBackupPlanNewSerializer(StacksBackupPolicyWriteSerializer):
    host = serializers.CharField(required=False, help_text="With ``folders``.")
    stack = serializers.CharField(required=False, help_text="With ``volumes``.")


class StacksBackupPlansSerializer(serializers.Serializer):
    plans = StacksBackupPolicySerializer(many=True)


class StacksBackupPlanFilesSerializer(serializers.Serializer):
    plan = StacksBackupPolicySerializer()
    backups = StacksBackupRowSerializer(many=True)
    restores = StacksBackupRestoreRowSerializer(many=True)
    can_back_up = serializers.BooleanField(help_text="The host's agent.yml allows it.")
    can_restore = serializers.BooleanField()


class StacksBackupStoreSerializer(serializers.Serializer):
    """A place backups go to. The secret is never shown, only that there is one. An
    admin who is not a full admin gets ``id`` and ``name``."""

    id = serializers.CharField()
    name = serializers.CharField()
    s3_url = serializers.CharField(required=False)
    s3_bucket = serializers.CharField(required=False)
    s3_region = serializers.CharField(required=False, allow_blank=True)
    s3_access_key = serializers.CharField(required=False, allow_blank=True)
    s3_secret_set = serializers.BooleanField(required=False)
    shared = serializers.BooleanField(required=False, help_text="Admins of every site may choose it.")
    plans = serializers.IntegerField(required=False)


class StacksBackupStoreWriteSerializer(serializers.Serializer):
    name = serializers.CharField(required=False)
    s3_url = serializers.CharField(required=False)
    s3_bucket = serializers.CharField(required=False)
    s3_region = serializers.CharField(required=False, allow_blank=True)
    s3_access_key = serializers.CharField(required=False, allow_blank=True)
    s3_secret = serializers.CharField(required=False, allow_blank=True)
    shared = serializers.BooleanField(required=False)
    totp = serializers.CharField(required=False)


class StacksBackupStoresSerializer(serializers.Serializer):
    stores = StacksBackupStoreSerializer(many=True)
    vigil_storage = serializers.BooleanField(help_text="Vigil's own backup storage is set up.")
    can_manage = serializers.BooleanField()


class StacksBackupDeleteSerializer(serializers.Serializer):
    totp = serializers.CharField(required=False)
    keep_files = serializers.BooleanField(
        required=False, help_text="Leave the files in the storage. Nothing can open them.")


class StacksBackupsIndexSerializer(serializers.Serializer):
    """The Backups tab."""

    policies = StacksBackupPolicySerializer(many=True)
    backups = StacksBackupRowSerializer(many=True)
    restores = StacksBackupRestoreRowSerializer(many=True)
    volumes = serializers.ListField(child=serializers.CharField())
    services = serializers.ListField(child=serializers.CharField())
    can_back_up = serializers.BooleanField(help_text="The host's agent.yml allows it.")
    can_restore = serializers.BooleanField()


class StacksBackupRestoreAskSerializer(serializers.Serializer):
    target = serializers.CharField(required=False, help_text="A new folder, for a folder.")
    in_place = serializers.BooleanField(required=False)
    confirm_name = serializers.CharField(required=False)
    totp = serializers.CharField(required=False)


class StacksBackupDownloadSerializer(serializers.Serializer):
    url = serializers.CharField()


class StacksBackupPartsAskSerializer(serializers.Serializer):
    from_part = serializers.IntegerField()
    count = serializers.IntegerField()


class StacksBackupPartSerializer(serializers.Serializer):
    part = serializers.IntegerField()
    url = serializers.CharField()


class StacksBackupPartsSerializer(serializers.Serializer):
    parts = StacksBackupPartSerializer(many=True)


class StacksBackupSourceSerializer(serializers.Serializer):
    url = serializers.CharField()


class StacksBackupReportSerializer(serializers.Serializer):
    """The agent's last word on a backup or restore: ``error``, or the result."""

    error = serializers.CharField(required=False)
    warning = serializers.CharField(required=False)
    size = serializers.IntegerField(required=False)
    sha256 = serializers.CharField(required=False)
    etags = serializers.ListField(child=serializers.CharField(), required=False)
    volume = serializers.CharField(required=False)


class StacksErrorSerializer(serializers.Serializer):
    """The hand-built refusal these views speak: ``detail`` with one sentence,
    plus the 401 an unconfirmed request gets — both optional, since validation
    and prune refuse with only ``detail``, reveal/deploy/remove/adopt also with
    ``needs_totp``."""

    detail = serializers.CharField(required=False)
    needs_totp = serializers.BooleanField(required=False)


class StacksRevisionRenamedSerializer(serializers.Serializer):
    """The revision name PATCH's answer: the number it renamed and the stored
    name, whitespace already collapsed."""

    number = serializers.IntegerField()
    name = serializers.CharField(allow_blank=True)


# ── Git credentials, pulling, and private registries ────────────────────────


class StacksGitCredentialSerializer(serializers.Serializer):
    """One Git credential as ``_cred_row`` builds it — never the secret. The
    key is write-only; ``has_known_hosts`` says whether an SSH credential
    pinned the Git server's host keys, without echoing them."""

    id = serializers.CharField()
    name = serializers.CharField()
    # A plain field on purpose: ``choices=[…]`` would make this a named enum
    # component, and drf-spectacular resolves two *kind* choice sets that no
    # other app shares into one hash-named enum — a schema warning with no
    # view file to attribute it to.
    kind = serializers.CharField(help_text="``token`` or ``ssh_key``.")
    git_host = serializers.CharField(
        help_text="The one Git server this credential may be used with."
    )
    username = serializers.CharField(allow_blank=True)
    has_known_hosts = serializers.BooleanField()
    site_id = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()


class StacksGitCredentialListSerializer(serializers.Serializer):
    results = StacksGitCredentialSerializer(many=True)


class StacksGitCredentialCreateSerializer(serializers.Serializer):
    """The POST body. ``secret`` is the access token or the private key, and
    an ``ssh_key`` also needs the server's ``known_hosts`` line; ``totp`` is
    the confirmation asked for before anything is stored."""

    name = serializers.CharField()
    kind = serializers.CharField(help_text="``token`` or ``ssh_key``.")
    git_host = serializers.CharField(
        help_text="The Git server's host name only, e.g. github.com."
    )
    username = serializers.CharField(required=False)
    secret = serializers.CharField(help_text="An HTTPS access token or a private key.")
    known_hosts = serializers.CharField(
        required=False,
        help_text="A known_hosts line for the Git server; an SSH key needs one.",
    )
    site_id = serializers.CharField(required=False, allow_null=True)
    totp = serializers.CharField(required=False)


class StacksPullSerializer(serializers.Serializer):
    """The pull's answer: whether the repository brought anything new, and
    the stack row as it stands after."""

    changed = serializers.BooleanField(
        help_text="False when the repository is still at the commit the current revision came from."
    )
    stack = StacksStackSerializer()


class StacksRegistryCredentialSerializer(serializers.Serializer):
    """One registry login as ``_row`` builds it. The password is write-only,
    and ``host_tags`` are the host tags this credential covers — none means
    every managed host of its site."""

    id = serializers.CharField()
    registry = serializers.CharField(help_text="The registry host as an image names it.")
    username = serializers.CharField()
    host_tags = serializers.ListField(child=serializers.CharField())
    site_id = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()


class StacksRegistryCredentialListSerializer(serializers.Serializer):
    results = StacksRegistryCredentialSerializer(many=True)


class StacksRegistryCredentialCreateSerializer(serializers.Serializer):
    """The POST body; ``registry`` is lowercased before it is checked."""

    registry = serializers.CharField(help_text="ghcr.io, docker.io, registry.local:5000.")
    username = serializers.CharField()
    password = serializers.CharField()
    host_tags = serializers.ListField(
        child=serializers.CharField(),
        required=False,
        help_text="Cover the hosts carrying one of these tags; empty covers every host of its site.",
    )
    site_id = serializers.CharField(required=False, allow_null=True)


class StacksRegistryAuthSerializer(serializers.Serializer):
    """The agent's docker-config triple for the registry it asked about."""

    username = serializers.CharField()
    password = serializers.CharField()
    serveraddress = serializers.CharField(help_text="The registry asked for, lowercased.")


# ── edge proxy + stack domains (dom.1) ──────────────────────────────────────


class StacksEdgeEnableSerializer(StacksTotpSerializer):
    """Enabling the edge proxy opens ports 80/443 on the host: the body is
    nothing but the TOTP confirmation."""


class StacksEdgeStatusSerializer(serializers.Serializer):
    """What the Domains tab shows before any route exists."""

    enabled = serializers.BooleanField(help_text="The vigil-edge stack is deployed here.")
    needs_agent = serializers.BooleanField(
        help_text="The host's agent does not advertise edge_proxy yet.")
    ports_taken = serializers.ListField(
        child=serializers.DictField(),
        help_text="Containers publishing 80 or 443 — each would block the proxy: "
                  '{"container": name, "port": n}.',
    )
    dns_hint = serializers.CharField()


class StacksDomainSerializer(serializers.Serializer):
    """One hostname routed to one service — POST body and stored row share it.

    On a POST only service/port/hostname are required; the rest default.
    """

    id = serializers.CharField(required=False)
    service = serializers.CharField(required=False)
    port = serializers.IntegerField(required=False)
    hostname = serializers.CharField(required=False)
    path_prefix = serializers.CharField(
        required=False, allow_blank=True,
        help_text='Route only this path prefix; empty routes the site root.')
    https = serializers.BooleanField(required=False)
    redirect_http = serializers.BooleanField(required=False)
    tls_mode = serializers.CharField(
        required=False,
        help_text="http01 | dns01 | internal — how the certificate is issued.")
    wildcard = serializers.BooleanField(
        required=False,
        help_text="Issue *.hostname; dns01 or internal only.")
    dns_credential = serializers.CharField(
        required=False, allow_blank=True, allow_null=True,
        help_text="POST: the DNS provider credential a dns01 route signs with.")
    dns_provider = serializers.CharField(
        required=False, allow_blank=True,
        help_text="The provider behind that credential ('' when none).")
    needs_edge_image = serializers.CharField(
        required=False, allow_blank=True,
        help_text="A provider the edge image was built without — the route "
                  "shows 'needs edge image with <provider>'; '' when fine.")
    basic_auth_usernames = serializers.ListField(
        child=serializers.CharField(), required=False,
        help_text="Usernames gated by basic auth — the hashes are never shown.")
    ip_allowlist = serializers.ListField(
        child=serializers.CharField(), required=False,
        help_text="CIDRs allowed to reach the route; empty allows everyone.")
    headers = serializers.DictField(
        child=serializers.BooleanField(), required=False,
        help_text="Security-header toggles among hsts, frame, nosniff, "
                  "referrer, permissions.")
    max_body_bytes = serializers.IntegerField(
        required=False, help_text="Refuse request bodies above this; 0 lifts it.")
    dns_ok = serializers.BooleanField(
        required=False, allow_null=True,
        help_text="Does the name resolve to this host? null = never checked.")
    cert_state = serializers.CharField(
        required=False,
        help_text="off | none | dns | pending | issued — see the Domains tab.")
    last_error = serializers.CharField(required=False, allow_blank=True)
    dns_hint = serializers.CharField(required=False)


class StacksDomainsListSerializer(serializers.Serializer):
    results = StacksDomainSerializer(many=True)


class StacksDomainQueuedSerializer(serializers.Serializer):
    """The saved route and the edge_apply task that reloaded Caddy with it."""

    id = serializers.CharField()
    task = serializers.CharField()
    run = serializers.CharField()


# ── DNS provider credentials + basic auth (dom.2) ───────────────────────────


class StacksDnsCredentialSerializer(serializers.Serializer):
    """One provider credential — never a secret. Which half of the secrets
    it holds shows as booleans; ``access_key_id`` is an identifier, not a
    secret, so it rides along for route53 rows."""

    id = serializers.CharField()
    name = serializers.CharField()
    provider = serializers.CharField(
        help_text="cloudflare | route53 | digitalocean | hetzner.")
    has_token = serializers.BooleanField()
    has_secret = serializers.BooleanField()
    access_key_id = serializers.CharField(allow_blank=True)
    region = serializers.CharField(allow_blank=True)
    site_id = serializers.CharField(allow_null=True)
    created_at = serializers.DateTimeField()


class StacksDnsCredentialListSerializer(serializers.Serializer):
    results = StacksDnsCredentialSerializer(many=True)


class StacksDnsCredentialCreateSerializer(serializers.Serializer):
    """The POST body: a token for the api_token providers, an AWS key pair
    for route53; ``totp`` is the confirmation asked before anything is stored."""

    name = serializers.CharField()
    provider = serializers.CharField(
        help_text="cloudflare | route53 | digitalocean | hetzner.")
    token = serializers.CharField(required=False)
    access_key_id = serializers.CharField(required=False)
    secret_access_key = serializers.CharField(required=False)
    region = serializers.CharField(required=False)
    site_id = serializers.CharField(required=False, allow_null=True)
    totp = serializers.CharField(required=False)


class StacksRevealedDnsCredentialSerializer(serializers.Serializer):
    """The credential in the clear — only ever after a TOTP step-up, and the
    reveal writes its own audit row. Unused provider fields come back empty."""

    provider = serializers.CharField()
    token = serializers.CharField(allow_blank=True)
    access_key_id = serializers.CharField(allow_blank=True)
    secret_access_key = serializers.CharField(allow_blank=True)
    region = serializers.CharField(allow_blank=True)


class StacksDomainAuthAddSerializer(StacksTotpSerializer):
    """Add one basic-auth user to a route. The password is made server-side;
    the body only names the user."""

    username = serializers.CharField()


class StacksDomainAuthAddedSerializer(serializers.Serializer):
    """The one and only time the generated password leaves the server."""

    username = serializers.CharField()
    password = serializers.CharField()
    task = serializers.CharField()
    run = serializers.CharField()


class StacksDomainAuthRemovedSerializer(serializers.Serializer):
    username = serializers.CharField()
    task = serializers.CharField()
    run = serializers.CharField()


class StacksAgentEdgeDnsSerializer(serializers.Serializer):
    """An edge DNS ticket redeemed by its host's agent (dom.2)."""

    dns = serializers.DictField(child=serializers.CharField(),
                               help_text="Env var name to DNS provider token.")


# ── container auto-update (upd.1) ──────────────────────────────────────────


class StacksUpdatePolicySerializer(serializers.Serializer):
    id = serializers.CharField()
    name = serializers.CharField()
    enabled = serializers.BooleanField()
    mode = serializers.CharField()
    stack = serializers.CharField(allow_null=True)
    host = serializers.CharField(allow_null=True)
    container_pattern = serializers.CharField()
    tag = serializers.CharField()
    cron_minute = serializers.CharField()
    cron_hour = serializers.CharField()
    cron_dow = serializers.CharField()
    window_hours = serializers.IntegerField()
    health_wait_seconds = serializers.IntegerField()
    max_parallel = serializers.IntegerField()
    exclude_patterns = serializers.ListField(child=serializers.CharField())


class StacksUpdatePolicyListSerializer(serializers.Serializer):
    policies = StacksUpdatePolicySerializer(many=True)


class StacksUpdatePolicyBodySerializer(serializers.Serializer):
    name = serializers.CharField(required=False)
    enabled = serializers.BooleanField(required=False)
    mode = serializers.CharField(required=False)
    stack = serializers.CharField(required=False, allow_null=True)
    host = serializers.CharField(required=False, allow_null=True)
    container_pattern = serializers.CharField(required=False)
    tag = serializers.CharField(required=False)
    cron_minute = serializers.CharField(required=False)
    cron_hour = serializers.CharField(required=False)
    cron_dow = serializers.CharField(required=False)
    window_hours = serializers.IntegerField(required=False, min_value=1, max_value=24)
    health_wait_seconds = serializers.IntegerField(required=False, min_value=10,
                                                   max_value=3600)
    max_parallel = serializers.IntegerField(required=False, min_value=1, max_value=10)
    exclude_patterns = serializers.ListField(child=serializers.CharField(),
                                             required=False, allow_null=True)


class StacksUpdateRunSerializer(serializers.Serializer):
    id = serializers.CharField()
    policy = serializers.CharField()
    host = serializers.CharField()
    container = serializers.CharField()
    state = serializers.CharField()
    old_image_digest = serializers.CharField()
    new_image_digest = serializers.CharField()
    log = serializers.CharField()
    started_at = serializers.DateTimeField(allow_null=True)
    finished_at = serializers.DateTimeField(allow_null=True)


class StacksUpdateRunListSerializer(serializers.Serializer):
    runs = StacksUpdateRunSerializer(many=True)
