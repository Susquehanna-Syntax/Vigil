"""Managed stacks API (M11) — single host, Free.

The .env never leaves the server unmasked except through ``env/reveal/``,
which asks for a TOTP code. Editing sends each key with a new value, or
``keep: true`` to keep the stored one, so the browser never has to hold the
secrets it is not changing.
"""

from django.db import transaction
from django.db.models import Q
from django.shortcuts import get_object_or_404
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin, is_admin_of, not_admin_of
from apps.hosts.crypto import decrypt_secret, encrypt_secret
from apps.hosts.models import Host
from vigil import hooks, scoping

from .api_schema import (
    StacksAdoptQueuedSerializer,
    StacksAdoptSerializer,
    StacksAgentEnvSerializer,
    StacksAgentHandoverSerializer,
    StacksComposeDescriptionSerializer,
    StacksDeployBodySerializer,
    StacksDeploySerializer,
    StacksEnvRevealSerializer,
    StacksErrorSerializer,
    StacksOkSerializer,
    StacksPrunedSerializer,
    StacksRemoveBodySerializer,
    StacksRevisionListSerializer,
    StacksRevisionNameSerializer,
    StacksRevisionRenamedSerializer,
    StacksRevisionsPruneSerializer,
    StacksStackCreateSerializer,
    StacksStackEditSerializer,
    StacksStackListSerializer,
    StacksStackSerializer,
    StacksTaskSerializer,
    StacksTotpSerializer,
    StacksUpdatePolicyBodySerializer,
    StacksUpdatePolicyListSerializer,
    StacksUpdatePolicySerializer,
    StacksUpdateRunListSerializer,
    StacksValidateSerializer,
)
from .models import (
    ContainerUpdatePolicy,
    ContainerUpdateRun,
    ManagedStack,
    StackRevision,
)
from .validation import (
    NAME_RE,
    StackError,
    describe_compose,
    parse_env,
    render_env,
    validate_compose,
)

STACKS_ROOT = "/opt/vigil/stacks"


def _env_pairs(stack_or_rev) -> list[tuple[str, str]]:
    blob = bytes(stack_or_rev.env_encrypted or b"")
    return parse_env(decrypt_secret(blob)) if blob else []


def _row(s: ManagedStack) -> dict:
    return {
        "id": str(s.id),
        "host_id": str(s.host_id),
        "hostname": s.host.hostname,
        "name": s.name,
        "compose_yaml": s.compose_yaml,
        "revision": s.revision,
        "working_dir": s.working_dir,
        "adopted": s.adopted,
        "compose_file": s.compose_file,
        "adopt_report": s.adopt_report or {},
        "git": (
            {
                "url": s.git_url,
                "branch": s.git_branch,
                "pin": s.git_pin,
                "path": s.git_path,
                "credential_id": str(s.git_credential_id)
                if s.git_credential_id
                else None,
                "commit": (
                    s.revisions.filter(number=s.revision)
                    .values_list("git_commit", flat=True)
                    .first()
                    or ""
                ),
            }
            if s.git_url
            else None
        ),
        "env": [{"key": k, "set": bool(v)} for k, v in _env_pairs(s)],
        "updated_at": s.updated_at.isoformat() if s.updated_at else None,
    }


def _merge_env(stack: ManagedStack | None, data) -> list[tuple[str, str]]:
    """New pairs from ``env_text`` (whole file) or ``env`` (key-by-key)."""
    if "env_text" in data:
        return parse_env(str(data.get("env_text") or ""))
    entries = data.get("env")
    if not isinstance(entries, list):
        raise StackError("env must be a list of {key, value} or {key, keep: true}")
    current = dict(_env_pairs(stack)) if stack else {}
    pairs, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise StackError("env must be a list of {key, value} or {key, keep: true}")
        key = str(entry.get("key") or "").strip()
        if key in seen:
            raise StackError(f".env key {key} is listed twice")
        seen.add(key)
        if entry.get("keep"):
            if key not in current:
                raise StackError(f".env key {key} has no stored value to keep")
            value = current[key]
        else:
            value = str(entry.get("value") or "")
        if "\n" in value:
            raise StackError(f".env key {key}: a value cannot span lines")
        pairs.append((key, value))
    return parse_env(render_env(pairs))  # same key rules as a pasted file


def _save(request, stack: ManagedStack, data, *, note: str) -> Response | None:
    if stack.git_url and "compose_yaml" in data:
        return Response(
            {
                "detail": "this stack's compose file comes from Git: change it in the "
                "repository and pull"
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    try:
        if "compose_yaml" in data:
            validate_compose(str(data["compose_yaml"]))
            stack.compose_yaml = str(data["compose_yaml"])
        if "env_text" in data or "env" in data:
            stack.env_encrypted = encrypt_secret(
                render_env(_merge_env(None if stack._state.adding else stack, data))
            )
    except StackError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    with transaction.atomic():
        if not stack._state.adding:
            stack.revision += 1
        stack.save()
        StackRevision.objects.create(
            stack=stack,
            number=stack.revision,
            compose_yaml=stack.compose_yaml,
            env_encrypted=stack.env_encrypted,
            note=note[:200],
            created_by=request.user,
        )
    hooks.emit("stack_saved", stack=stack, user=request.user, revision=stack.revision)
    return None


@extend_schema(methods=["GET"], parameters=[
    OpenApiParameter("host", OpenApiTypes.UUID,
                     description="Only stacks on this host. Default: every visible stack."),
], responses={200: StacksStackListSerializer})
@extend_schema(
    methods=["POST"],
    request=StacksStackCreateSerializer,
    responses={201: StacksStackSerializer, 400: StacksErrorSerializer},
)
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
@scoping.module_view("stacks")
def stack_index(request):
    if request.method == "GET":
        qs = scoping.filter_by_site(
            ManagedStack.objects.select_related("host"), request.user, path="host__"
        )
        if host_id := request.query_params.get("host"):
            import uuid

            try:
                qs = qs.filter(host_id=uuid.UUID(str(host_id)))
            except ValueError:
                return Response(
                    {"detail": "host must be a host id"},
                    status=status.HTTP_400_BAD_REQUEST,
                )
        # A compose file is for the admins of its host's site, as each stack's
        # own page is: seeing the host is not enough.
        stacks = list(qs)
        scoping.prime_site_ids([s.host for s in stacks])
        return Response({"results": [_row(s) for s in stacks if is_admin_of(request.user, s.host)]})
    host, denied = scoping.host_or_404(request, request.data.get("host_id"))
    if denied:
        return denied
    if denied := not_admin_of(request.user, [host]):
        return denied
    name = str(request.data.get("name") or "").strip()
    if not NAME_RE.match(name):
        return Response(
            {"detail": "name must be lowercase letters, digits, _ or -"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if ManagedStack.objects.filter(host=host, name=name).exists():
        return Response(
            {"detail": f"{host.hostname} already has a stack called {name}"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    from apps.hosts.models import ContainerStack

    if ContainerStack.objects.filter(
        host=host, project=name, container_count__gt=0
    ).exists():
        # Deploying under a running project's name would take over its
        # containers (compose -p <name>): adopt that one instead.
        return Response(
            {
                "detail": f"{host.hostname} already runs a compose stack called {name} "
                f"— adopt it to manage it"
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    stack = ManagedStack(
        host=host,
        name=name,
        created_by=request.user,
        working_dir=f"{STACKS_ROOT}/{name}",
    )
    if "git" in request.data:
        return _create_from_git(request, stack)
    if "compose_yaml" not in request.data:
        return Response(
            {"detail": "compose_yaml (or git) is required"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    if error := _save(request, stack, request.data, note="created"):
        return error
    return Response(_row(stack), status=status.HTTP_201_CREATED)


def _create_from_git(request, stack: ManagedStack) -> Response:
    """A new stack whose compose file comes from a repository: fetch it,
    check it like any compose file, and store revision 1 with its source."""
    from . import git_views, gitsource

    if denied := git_views.credential_step_up(request):
        return denied
    try:
        git_views.apply_git_settings(stack, request.data)
        if "env_text" in request.data or "env" in request.data:
            stack.env_encrypted = encrypt_secret(
                render_env(_merge_env(None, request.data))
            )
        git_views.pull(stack, request.user, note="created from Git")
    except (gitsource.GitSourceError, StackError) as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    return Response(_row(stack), status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksValidateSerializer,
    responses={200: StacksComposeDescriptionSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_validate(request):
    """Tell the editor what this compose text says — 200 whether it's valid
    or not, so a bad file is an answer and never a failed request."""
    text = str(request.data.get("compose_yaml") or "")
    keys = request.data.get("env_keys")
    env_keys = [k for k in keys if isinstance(k, str)] if isinstance(keys, list) else []
    return Response(describe_compose(text, env_keys))


def _stack_or_404(request, stack_id):
    stack = get_object_or_404(ManagedStack.objects.select_related("host"), pk=stack_id)
    if not scoping.host_in_scope(request.user, stack.host):
        return None
    return stack


@extend_schema(methods=["GET"], responses={200: StacksStackSerializer})
@extend_schema(
    methods=["PUT"],
    request=StacksStackEditSerializer,
    responses={200: StacksStackSerializer, 400: StacksErrorSerializer},
)
@extend_schema(methods=["DELETE"], request=None, responses={204: None})
@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_detail(request, stack_id):
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    if request.method == "GET":
        return Response(_row(stack))
    if request.method == "DELETE":
        # The stack keeps running on the host; removing it there is a
        # stack_remove task (phase 09). This only forgets Vigil's copy.
        from .backups import kept_backups

        if kept := kept_backups(policy__stack=stack):
            return Response(
                {"detail": f"{kept} volume backup(s) of this stack could not be opened any more: "
                 "delete its backup policies first"},
                status=status.HTTP_409_CONFLICT)
        from apps.hosts.models import ContainerStack

        seen = ContainerStack.objects.filter(host=stack.host, project=stack.name)
        if stack.host.docker_containers.filter(stack=stack.name).exists():
            seen.update(ownership=ContainerStack.Ownership.EXTERNAL)
        else:
            seen.delete()   # or a stack that is down stays listed as Vigil's for ever
        stack.delete()
        hooks.emit("stack_deleted", stack=stack, user=request.user)
        return Response(status=status.HTTP_204_NO_CONTENT)
    if "git" in request.data:
        # New repository settings take effect by pulling them.
        from . import git_views, gitsource

        if not stack.git_url:
            return Response(
                {
                    "detail": "a stack edited in Vigil cannot be switched to Git; "
                    "create a new stack from the repository"
                },
                status=status.HTTP_400_BAD_REQUEST,
            )
        if denied := git_views.credential_step_up(request):
            return denied
        env_given = "env" in request.data or "env_text" in request.data
        try:
            git_views.apply_git_settings(stack, request.data)
            if env_given:
                # The .env edited alongside goes into the revision the pull makes.
                stack.env_encrypted = encrypt_secret(
                    render_env(_merge_env(stack, request.data))
                )
            changed = git_views.pull(stack, request.user, note="Git settings changed")
        except (gitsource.GitSourceError, StackError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
        if not changed:
            # Same commit: the settings (a branch at that commit, another
            # credential) still stick, and a .env edit is its own revision.
            if env_given:
                if error := _save(
                    request,
                    stack,
                    request.data,
                    note=str(request.data.get("note") or "edited"),
                ):
                    return error
            else:
                stack.save(
                    update_fields=[
                        "git_url",
                        "git_branch",
                        "git_pin",
                        "git_path",
                        "git_credential",
                    ]
                )
        return Response(_row(stack))
    if error := _save(
        request, stack, request.data, note=str(request.data.get("note") or "edited")
    ):
        return error
    return Response(_row(stack))


@extend_schema(request=None, responses={200: StacksRevisionListSerializer})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_revisions(request, stack_id):
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    current_env = dict(_env_pairs(stack))
    return Response(
        {
            "results": [
                {
                    "number": r.number,
                    "name": r.name,
                    "note": r.note,
                    "compose_yaml": r.compose_yaml,
                    "git_commit": r.git_commit,
                    "current": r.number == stack.revision,
                    "deployed": r.number == stack.deployed_revision,
                    "env_keys": list(env),
                    # Names only: what changed, never what it was or is.
                    "env_changed": [k for k, v in env.items() if k in current_env and current_env[k] != v],
                    "created_by": r.created_by.username if r.created_by else None,
                    "created_at": r.created_at.isoformat(),
                }
                for r, env in ((r, dict(_env_pairs(r))) for r in stack.revisions.all()[:50])
            ]
        }
    )


@extend_schema(
    request=StacksRevisionNameSerializer,
    responses={200: StacksRevisionRenamedSerializer, 400: StacksErrorSerializer},
)
@api_view(["PATCH"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_revision_name(request, stack_id, number):
    """Name a revision ({"name": "before the 2.0 upgrade"}; "" clears it)."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    rev = stack.revisions.filter(number=number).first()
    if rev is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    name = request.data.get("name")
    if not isinstance(name, str) or len(name.strip()) > 80:
        return Response(
            {"detail": "name must be text of at most 80 characters"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    rev.name = " ".join(name.split())
    rev.save(update_fields=["name"])
    return Response({"number": rev.number, "name": rev.name})


@extend_schema(request=None, responses={201: StacksStackSerializer, 400: StacksErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_revision_restore(request, stack_id, number):
    """Go back to a revision: its compose file and .env become the next one.

    Its .env never passes through the browser. The file is checked again,
    since what a stack may contain can have tightened since it was saved."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    rev = stack.revisions.filter(number=number).first()
    if rev is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    if error := _save(
        request,
        stack,
        {"compose_yaml": rev.compose_yaml, "env_text": render_env(_env_pairs(rev))},
        note=f"back to r{rev.number}",
    ):
        return error
    return Response(_row(stack), status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksRevisionsPruneSerializer,
    responses={200: StacksPrunedSerializer, 400: StacksErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_revisions_prune(request, stack_id):
    """Delete old revisions: {"keep": N} keeps the newest N plus every named
    one; {"numbers": [..]} deletes exactly those. Either way the current
    revision and the one last deployed stay — they are what the stack is."""
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    protected = {stack.revision, stack.deployed_revision}
    revs = stack.revisions.order_by("-number")
    keep, numbers = request.data.get("keep"), request.data.get("numbers")
    if numbers is not None:
        if not isinstance(numbers, list) or not all(
            isinstance(n, int) for n in numbers
        ):
            return Response(
                {"detail": "numbers must be a list of revision numbers"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        doomed = revs.filter(number__in=numbers).exclude(
            number__in=[p for p in protected if p]
        )
    elif isinstance(keep, int) and not isinstance(keep, bool) and keep >= 1:
        newest = list(revs.values_list("number", flat=True)[:keep])
        doomed = (
            revs.exclude(number__in=newest)
            .exclude(name__gt="")
            .exclude(number__in=[p for p in protected if p])
        )
    else:
        return Response(
            {"detail": "send keep (at least 1) or numbers"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    deleted = sorted(doomed.values_list("number", flat=True))
    doomed.delete()
    hooks.emit(
        "stack_revisions_pruned", stack=stack, user=request.user, numbers=deleted
    )
    return Response({"deleted": deleted, "remaining": stack.revisions.count()})


@extend_schema(
    request=StacksTotpSerializer,
    responses={200: StacksEnvRevealSerializer, 401: StacksErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_env_reveal(request, stack_id):
    """The .env in the clear — TOTP, every time."""
    from apps.accounts.totp import require_totp_confirmation

    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    if error := require_totp_confirmation(request.user, request.data):
        return Response(
            {
                "detail": f"Showing secrets needs confirmation: {error}",
                "needs_totp": True,
            },
            status=status.HTTP_401_UNAUTHORIZED,
        )
    hooks.emit("stack_env_revealed", stack=stack, user=request.user)
    return Response({"env": [{"key": k, "value": v} for k, v in _env_pairs(stack)]})


def _dispatch(request, stack: ManagedStack, actions: list[dict], name: str):
    """Build, validate and queue one signed task for the stack's host."""
    import secrets

    import yaml

    from apps.tasks.dispatch import task_params
    from apps.tasks.models import Task, TaskRun
    from apps.tasks.spec import parse_and_validate

    spec = parse_and_validate(yaml.safe_dump({"name": name[:120], "actions": actions}))
    params, risk, expires_at = task_params(spec)
    run = TaskRun.objects.create(
        name_snapshot=name[:120],
        requested_by=request.user,
        host_count=1,
        step_count=len(actions),
    )
    return Task.objects.create(
        host=stack.host,
        run=run,
        requested_by=request.user,
        step_label=name[:120],
        action="_script",
        params=params,
        risk_level=risk,
        state=Task.State.PENDING,
        expires_at=expires_at,
        nonce=secrets.token_hex(32),
    )


def _confirmed(request) -> Response | None:
    from apps.accounts.totp import require_totp_confirmation

    if error := require_totp_confirmation(request.user, request.data):
        return Response(
            {"detail": f"This needs confirmation: {error}", "needs_totp": True},
            status=status.HTTP_401_UNAUTHORIZED,
        )
    return None


@extend_schema(
    request=StacksDeployBodySerializer,
    responses={
        201: StacksDeploySerializer,
        400: StacksErrorSerializer,
        401: StacksErrorSerializer,
    },
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_deploy(request, stack_id):
    """Deploy the stack's current revision to its host — a high-risk signed
    task, TOTP. The .env goes as a one-time ticket, never in the task."""
    from datetime import timedelta

    from django.utils.timezone import now

    from .models import EnvTicket

    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    # A stack task runs as root on its host: tasks:run in that host's site (SEC-1).
    from apps.tasks.authz import run_denied

    if refused := run_denied(request.user, [stack.host]):
        return refused
    if denied := _confirmed(request):
        return denied
    source = {}
    if stack.git_url and "stack_source" not in set(stack.host.agent_features or []):
        # An older agent would ignore the source ticket and build with no source.
        return Response(
            {
                "detail": f"{stack.host.hostname}'s agent is too old for stacks from Git — "
                "update the agent first"
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    if stack.git_url:
        # Tracking a branch means a deploy takes its latest commit; a pinned
        # stack re-fetches the same one (and makes no revision).
        from . import git_views, gitsource

        try:
            git_views.pull(stack, request.user)
            source = git_views.deploy_source_params(stack)
        except (gitsource.GitSourceError, StackError) as exc:
            return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    params = {
        "project": stack.name,
        "compose": stack.compose_yaml,
        "working_dir": stack.working_dir,
        "revision": stack.revision,
        **source,
    }
    # A Git stack builds its images from the source it ships, and plain `up`
    # only builds an image that is missing: the new commit would never run.
    rebuilds = bool(stack.git_url) and "stack_build" in set(
        stack.host.agent_features or []
    )
    if rebuilds:
        params["build"] = True
    if stack.compose_file != "compose.yaml":
        params["compose_file"] = stack.compose_file
    if bytes(stack.env_encrypted or b""):
        ticket = EnvTicket.objects.create(
            stack=stack,
            revision=stack.revision,
            host=stack.host,
            expires_at=now() + timedelta(hours=EnvTicket.TTL_HOURS),
        )
        params["env_ticket"] = str(ticket.id)
    task = _dispatch(
        request,
        stack,
        [{"id": "deploy", "type": "stack_deploy", "params": params}],
        f"Deploy stack {stack.name} (r{stack.revision})",
    )
    stack.deployed_revision = stack.revision
    stack.save(update_fields=["deployed_revision"])
    # Record the project as Vigil's now: until the host's next check-in
    # reports its containers, the Containers page would otherwise call a
    # stack that is being deployed "not deployed".
    from apps.hosts.models import ContainerStack

    ContainerStack.objects.update_or_create(
        host=stack.host,
        project=stack.name,
        defaults={
            "ownership": (
                ContainerStack.Ownership.ADOPTED
                if stack.adopted
                else ContainerStack.Ownership.MANAGED
            )
        },
    )
    hooks.emit("stack_deployed", stack=stack, user=request.user, task=task)
    body = {"task": str(task.id), "run": str(task.run_id)}
    if stack.git_url:
        # An agent from before 2026.15.1 cannot rebuild: the deploy still
        # places the new source, but the old image keeps running.
        body["rebuilds"] = rebuilds
    return Response(body, status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksRemoveBodySerializer,
    responses={201: StacksTaskSerializer, 401: StacksErrorSerializer},
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_remove(request, stack_id):
    stack = _stack_or_404(request, stack_id)
    if stack is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    # A stack task runs as root on its host: tasks:run in that host's site (SEC-1).
    from apps.tasks.authz import run_denied

    if refused := run_denied(request.user, [stack.host]):
        return refused
    if denied := _confirmed(request):
        return denied
    delete_files = bool(request.data.get("delete_files")) and not stack.adopted
    task = _dispatch(
        request,
        stack,
        [
            {
                "id": "remove",
                "type": "stack_remove",
                "params": {
                    "project": stack.name,
                    "working_dir": stack.working_dir,
                    "delete_files": delete_files,
                },
            }
        ],
        f"Take down stack {stack.name}",
    )
    return Response(
        {"task": str(task.id), "run": str(task.run_id)}, status=status.HTTP_201_CREATED
    )


@extend_schema(request=None, responses={200: StacksAgentEnvSerializer})
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token"
)
@api_view(["GET"])
@permission_classes([AllowAny])
def agent_stack_env(request, ticket_id):
    """The agent redeems a deploy's env ticket — once, before it expires,
    and only for its own host."""
    from django.db import transaction as _tx
    from django.utils.timezone import now

    from apps.hosts.authentication import authenticate_agent

    from .models import EnvTicket

    host, err = authenticate_agent(request)
    if err:
        return err
    with _tx.atomic():
        ticket = (
            EnvTicket.objects.select_for_update()
            .select_related("stack")
            .filter(pk=ticket_id, host=host)
            .first()
        )
        if ticket is None or ticket.used_at is not None or ticket.expires_at <= now():
            return Response(
                {"detail": "ticket unknown, used or expired"},
                status=status.HTTP_404_NOT_FOUND,
            )
        ticket.used_at = now()
        ticket.save(update_fields=["used_at"])
        rev = (
            ticket.stack.revisions.filter(number=ticket.revision).first()
            or ticket.stack
        )
    return Response({"env": render_env(_env_pairs(rev))})


@extend_schema(
    request=StacksAdoptSerializer,
    responses={
        201: StacksAdoptQueuedSerializer,
        400: StacksErrorSerializer,
        401: StacksErrorSerializer,
    },
)
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def stack_adopt(request):
    """Take over a stack already running on a host, where it stands (TOTP).

    Queues a stack_read task; the agent hands the compose file and .env to
    the ticket, and the stack becomes managed — recreating nothing."""
    from datetime import timedelta

    from django.utils.timezone import now

    from .models import AdoptTicket

    host, denied = scoping.host_or_404(request, request.data.get("host_id"))
    if denied:
        return denied
    if denied := not_admin_of(request.user, [host]):
        return denied
    project = str(request.data.get("project") or "")
    if not NAME_RE.match(project):
        return Response(
            {"detail": "not a compose project name"}, status=status.HTTP_400_BAD_REQUEST
        )
    if ManagedStack.objects.filter(host=host, name=project).exists():
        return Response(
            {"detail": f"{project} is already managed"},
            status=status.HTTP_400_BAD_REQUEST,
        )
    # A stack task runs as root on its host: tasks:run in that host's site (SEC-1).
    from apps.tasks.authz import run_denied

    if refused := run_denied(request.user, [host]):
        return refused
    if denied := _confirmed(request):
        return denied
    ticket = AdoptTicket.objects.create(
        host=host,
        project=project,
        requested_by=request.user,
        expires_at=now() + timedelta(hours=AdoptTicket.TTL_HOURS),
    )
    placeholder = ManagedStack(host=host, name=project)
    task = _dispatch(
        request,
        placeholder,
        [
            {
                "id": "read",
                "type": "stack_read",
                "params": {"project": project, "adopt_ticket": str(ticket.id)},
            }
        ],
        f"Adopt stack {project}",
    )
    return Response(
        {"ticket": str(ticket.id), "task": str(task.id)}, status=status.HTTP_201_CREATED
    )


@extend_schema(
    request=StacksAgentHandoverSerializer,
    responses={
        200: StacksOkSerializer,
        400: StacksErrorSerializer,
        404: StacksErrorSerializer,
    },
)
@scoping.system_view(
    reason="agent API: the caller is a host, authenticated by its agent token"
)
@api_view(["POST"])
@permission_classes([AllowAny])
def agent_stack_adopt(request, ticket_id):
    """The agent hands over an adopted stack's files — once, for its host."""
    from django.db import transaction as _tx
    from django.utils.timezone import now

    from apps.hosts.authentication import authenticate_agent
    from apps.hosts.models import ContainerStack

    from .models import AdoptTicket

    host, err = authenticate_agent(request)
    if err:
        return err
    data = request.data
    with _tx.atomic():
        ticket = (
            AdoptTicket.objects.select_for_update()
            .filter(pk=ticket_id, host=host)
            .first()
        )
        if ticket is None or ticket.used_at is not None or ticket.expires_at <= now():
            return Response(
                {"detail": "ticket unknown, used or expired"},
                status=status.HTTP_404_NOT_FOUND,
            )
        ticket.used_at = now()
        try:
            if str(data.get("project") or "") != ticket.project:
                raise StackError("the files are for a different stack")
            compose = str(data.get("compose") or "")
            validate_compose(compose)
            env_pairs = parse_env(str(data.get("env") or ""))
            compose_file = str(data.get("compose_file") or "compose.yaml")[:100]
            working_dir = str(data.get("working_dir") or "")[:500]
            if not working_dir.startswith("/") or ".." in working_dir.split("/"):
                raise StackError("the stack's folder is not an absolute path")
        except StackError as exc:
            ticket.error = str(exc)[:500]
            ticket.save(update_fields=["used_at", "error"])
            return Response(
                {"detail": ticket.error}, status=status.HTTP_400_BAD_REQUEST
            )
        ticket.save(update_fields=["used_at"])
        stack = ManagedStack(
            host=host,
            name=ticket.project,
            compose_yaml=compose,
            env_encrypted=encrypt_secret(render_env(env_pairs)) if env_pairs else b"",
            working_dir=working_dir,
            compose_file=compose_file,
            adopted=True,
            adopt_report=data.get("hashes")
            if isinstance(data.get("hashes"), dict)
            else {},
            created_by=ticket.requested_by,
        )
        stack.save()
        StackRevision.objects.create(
            stack=stack,
            number=1,
            compose_yaml=compose,
            env_encrypted=stack.env_encrypted,
            note="adopted",
            created_by=ticket.requested_by,
        )
        ContainerStack.objects.filter(host=host, project=ticket.project).update(
            ownership=ContainerStack.Ownership.ADOPTED
        )
    hooks.emit("stack_saved", stack=stack, user=ticket.requested_by, revision=1)
    return Response({"ok": True})


# ── container auto-update policies (upd.1) ─────────────────────────────────


def _visible_policies(user):
    """The update policies *user* may read: those for a host they can see, and
    those for a tag, which name no host."""
    hosts = scoping.filter_by_site(Host.objects.all(), user)
    return ContainerUpdatePolicy.objects.filter(
        Q(host__in=hosts) | Q(stack__host__in=hosts) | Q(host=None, stack=None))


def _policy_payload(p) -> dict:
    return {
        "id": str(p.pk),
        "name": p.name,
        "enabled": p.enabled,
        "mode": p.mode,
        "stack": str(p.stack_id) if p.stack_id else None,
        "host": str(p.host_id) if p.host_id else None,
        "container_pattern": p.container_pattern,
        "tag": p.tag,
        "cron_minute": p.cron_minute,
        "cron_hour": p.cron_hour,
        "cron_dow": p.cron_dow,
        "window_hours": p.window_hours,
        "health_wait_seconds": p.health_wait_seconds,
        "max_parallel": p.max_parallel,
        "exclude_patterns": list(p.exclude_patterns or []),
    }


def _policy_target_error(data) -> str:
    """The API insists on one target (the module reads none as "everything"
    for hand-made rows, but the UI must be explicit)."""
    if not (data.get("stack") or data.get("host") or data.get("tag")):
        return "set a target: a stack, a host, or a tag"
    if data.get("stack") and (data.get("host") or data.get("tag")):
        return "a stack policy cannot also name a host or a tag"
    if data.get("container_pattern") and not data.get("host"):
        return "container_pattern only narrows a host target"
    return ""


def _policy_fk(value, model, field: str):
    if not value:
        return None
    obj = model.objects.filter(pk=value).first()
    if obj is None:
        raise StackError(f"unknown {field}")
    return obj


@extend_schema(
    request=StacksUpdatePolicyBodySerializer,
    responses={
        200: StacksUpdatePolicyListSerializer,
        201: StacksUpdatePolicySerializer,
        400: StacksErrorSerializer,
        403: StacksErrorSerializer,
    },
)
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated])
def update_policies(request):
    """List the auto-update policies; admins create them."""
    if request.method == "GET":
        return Response(
            {"policies": [_policy_payload(p)
                          for p in _visible_policies(request.user)]}
        )
    if not scoping.is_instance_admin(request.user):
        # A policy can target any site's hosts: install admins only.
        return Response({"detail": "install admins only"},
                        status=status.HTTP_403_FORBIDDEN)
    data = request.data
    body = StacksUpdatePolicyBodySerializer(data=data)
    body.is_valid(raise_exception=False)
    if err := _policy_target_error(data):
        return Response({"detail": err}, status=status.HTTP_400_BAD_REQUEST)
    name = str(data.get("name") or "").strip()[:120]
    if not name:
        return Response({"detail": "name is required"},
                        status=status.HTTP_400_BAD_REQUEST)
    if ContainerUpdatePolicy.objects.filter(name=name).exists():
        return Response({"detail": f"a policy named {name!r} already exists"},
                        status=status.HTTP_400_BAD_REQUEST)
    try:
        stack = _policy_fk(data.get("stack"), ManagedStack, "stack")
        host = _policy_fk(data.get("host"), Host, "host")
    except StackError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    policy = ContainerUpdatePolicy(name=name, created_by=request.user, **{
        f: body.validated_data[f]
        for f in ("mode", "enabled", "container_pattern", "tag", "cron_minute",
                  "cron_hour", "cron_dow", "window_hours", "health_wait_seconds",
                  "max_parallel", "exclude_patterns")
        if f in body.validated_data
    })
    if policy.host_id and policy.container_pattern:
        policy.container_pattern = str(data.get("container_pattern"))[:200]
    policy.stack, policy.host = stack, host
    policy.save()
    hooks.emit("container_update_policy_saved", policy=policy, user=request.user,
               action="created")
    return Response(_policy_payload(policy), status=status.HTTP_201_CREATED)


@extend_schema(
    request=StacksUpdatePolicyBodySerializer,
    responses={
        200: StacksUpdatePolicySerializer,
        204: OpenApiTypes.NONE,
        400: StacksErrorSerializer,
        403: StacksErrorSerializer,
        404: StacksErrorSerializer,
    },
)
@api_view(["GET", "PATCH", "DELETE"])
@permission_classes([IsAuthenticated])
def update_policy_detail(request, policy_id):
    policy = _visible_policies(request.user).filter(pk=policy_id).first()
    if policy is None:
        return Response(status=status.HTTP_404_NOT_FOUND)
    if request.method == "GET":
        return Response(_policy_payload(policy))
    if not scoping.is_instance_admin(request.user):
        # A policy can target any site's hosts: install admins only.
        return Response({"detail": "install admins only"},
                        status=status.HTTP_403_FORBIDDEN)
    if request.method == "DELETE":
        policy.delete()
        hooks.emit("container_update_policy_saved", policy=policy,
                   user=request.user, action="deleted")
        return Response(status=status.HTTP_204_NO_CONTENT)
    data = request.data
    body = StacksUpdatePolicyBodySerializer(data=data, partial=True)
    body.is_valid()
    merged = {**{f: getattr(policy, f) for f in ("stack_id", "host_id", "tag",
                                                 "container_pattern")},
              **{f: data.get(f, getattr(policy, f))
                 for f in ("mode", "enabled", "tag", "container_pattern")},
              **{f: data.get(f) or getattr(policy, f)
                 for f in ("stack", "host")}}
    if err := _policy_target_error(merged):
        return Response({"detail": err}, status=status.HTTP_400_BAD_REQUEST)
    for field in ("mode", "cron_minute", "cron_hour", "cron_dow",
                  "health_wait_seconds", "window_hours", "max_parallel",
                  "exclude_patterns", "enabled"):
        if field in body.validated_data:
            setattr(policy, field, body.validated_data[field])
    if "container_pattern" in body.validated_data:
        policy.container_pattern = body.validated_data["container_pattern"][:200]
    try:
        if "stack" in data:
            policy.stack = _policy_fk(data.get("stack"), ManagedStack, "stack")
        if "host" in data:
            policy.host = _policy_fk(data.get("host"), Host, "host")
    except StackError as exc:
        return Response({"detail": str(exc)}, status=status.HTTP_400_BAD_REQUEST)
    policy.save()
    hooks.emit("container_update_policy_saved", policy=policy, user=request.user,
               action="updated")
    return Response(_policy_payload(policy))


@extend_schema(
    parameters=[
        OpenApiParameter("host", OpenApiTypes.UUID),
        OpenApiParameter("policy", OpenApiTypes.UUID),
    ],
    responses={200: StacksUpdateRunListSerializer},
)
@api_view(["GET"])
@permission_classes([IsAuthenticated])
def update_runs(request):
    """The update history — newest first, optionally narrowed to one host."""
    runs = ContainerUpdateRun.objects.select_related("policy")
    if host_id := request.query_params.get("host"):
        runs = runs.filter(host_id=host_id)
    if policy_id := request.query_params.get("policy"):
        runs = runs.filter(policy_id=policy_id)
    return Response({"runs": [
        {
            "id": str(r.pk),
            "policy": r.policy.name,
            "policy_id": str(r.policy_id),
            "host": str(r.host_id),
            "container": r.container,
            "state": r.state,
            "old_image_digest": r.old_image_digest,
            "new_image_digest": r.new_image_digest,
            "log": r.log,
            "started_at": r.started_at,
            "finished_at": r.finished_at,
        }
        for r in runs[:200]
    ]})
