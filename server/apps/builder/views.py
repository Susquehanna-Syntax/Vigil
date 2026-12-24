"""The builder: from a few tasks to something that runs, in one place. For admins,
like the pages of everything it makes."""

import uuid

from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import serializers, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response

from apps.accounts.permissions import IsAdmin
from apps.accounts.totp import require_totp_confirmation
from vigil import scoping

from . import cards, describe
from .make import make
from .models import Draft
from .names import with_names
from .plan import PlanError, read
from .serializers import (
    BuilderErrorSerializer, CardSerializer, CheckSerializer, DescribeSerializer, DraftSerializer,
    MadeSerializer, MakeRequestSerializer, PlanSerializer, StartSerializer,
)
from .start import STARTS

#: Enough for anyone's half-finished ideas.
MAX_DRAFTS = 100
#: A plan is a few steps of text; this stops a draft from becoming a file store.
MAX_PLAN = 512 * 1024


class StartRequestSerializer(serializers.Serializer):
    kind = serializers.ChoiceField(choices=sorted(STARTS))
    ids = serializers.ListField(child=serializers.CharField(max_length=300), min_length=1, max_length=500)


def _bad(text, **more) -> Response:
    return Response({"detail": str(text), **more}, status=status.HTTP_400_BAD_REQUEST)


def _plan(data) -> dict:
    plan = PlanSerializer(data=data)
    plan.is_valid(raise_exception=True)
    return plan.validated_data


def _site(request, plan):
    """Put the plan in a site this person may write in, or give the refusal."""
    site_id, denied = scoping.site_for_write(request.user, plan.get("site_id"))
    plan["site_id"] = site_id
    return denied


def _problems(reading) -> list[dict]:
    return [{"step": step, "text": text} for step, text in reading.problems]


@extend_schema(responses={200: CardSerializer(many=True)})
@api_view(["GET"])
@permission_classes([IsAuthenticated, IsAdmin])
def action_cards(request):
    """Every action a step can be, with the fields of its form."""
    return Response(with_names(cards.cards(), request.user))


@extend_schema(request=PlanSerializer, responses={200: CheckSerializer, 400: BuilderErrorSerializer,
                                                  403: BuilderErrorSerializer, 404: BuilderErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def check(request):
    """What a plan would do and what is still wrong with it. Writes nothing."""
    plan = _plan(request.data)
    if denied := _site(request, plan):
        return denied
    reading = read(request.user, plan)
    return Response({"problems": _problems(reading), "hosts": len(reading.hosts),
                     "outside_waves": reading.outside_waves, "risky_steps": reading.risky_steps,
                     "needs_code": reading.needs_code})


@extend_schema(request=MakeRequestSerializer, responses={
    201: MadeSerializer, 400: BuilderErrorSerializer, 401: BuilderErrorSerializer,
    403: BuilderErrorSerializer, 404: BuilderErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def switch_on(request):
    """Make everything the plan describes, all or nothing."""
    plan = _plan(request.data.get("plan") or {})
    if denied := _site(request, plan):
        return denied
    reading = read(request.user, plan)
    if reading.problems:
        return _bad(reading.problems[0][1], problems=_problems(reading))
    if reading.needs_code and (error := require_totp_confirmation(request.user, request.data)):
        return Response({"detail": error, "needs_totp": True}, status=status.HTTP_401_UNAUTHORIZED)
    try:
        made = make(request.user, plan, reading)
    except PlanError as exc:
        return _bad(exc)
    if draft := _own_draft(request.user, request.data.get("draft_id")):
        draft.delete()
    return Response({"playbook_id": str(made.playbook.pk), "kind": made.kind, "id": made.id},
                    status=status.HTTP_201_CREATED)


@extend_schema(request=StartRequestSerializer, responses={200: StartSerializer, 400: BuilderErrorSerializer})
@api_view(["POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def start(request):
    """A plan filled in from something that is already there."""
    wanted = StartRequestSerializer(data=request.data)
    wanted.is_valid(raise_exception=True)
    try:
        plan, note = STARTS[wanted.validated_data["kind"]](request.user, wanted.validated_data["ids"])
    except PlanError as exc:
        return _bad(exc)
    return Response({"plan": plan, "note": note})


@extend_schema(methods=["GET"], responses={200: serializers.ListSerializer(child=serializers.DictField())})
@extend_schema(methods=["POST"], request=DescribeSerializer,
               responses={200: StartSerializer, 400: BuilderErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def describe_it(request):
    """GET: the AI providers there are to ask. POST: a draft from a sentence."""
    if request.method == "GET":
        return Response([{"id": p.pk, "name": p.name} for p in describe.providers()])
    wanted = DescribeSerializer(data=request.data)
    wanted.is_valid(raise_exception=True)
    try:
        plan, note = describe.draft(wanted.validated_data["text"], wanted.validated_data.get("provider_id"))
    except PlanError as exc:
        return _bad(exc)
    return Response({"plan": plan, "note": note})


def _own_draft(user, draft_id):
    try:
        return Draft.objects.filter(owner=user, pk=uuid.UUID(str(draft_id))).first()
    except ValueError:
        return None


def _keep(draft: Draft, data) -> Response | None:
    plan = data.get("plan")
    if not isinstance(plan, dict):
        return _bad("A draft needs a plan")
    if len(str(plan)) > MAX_PLAN:
        return _bad("This is too much for one draft")
    draft.plan, draft.name = plan, str(plan.get("name") or "").strip()[:120]
    draft.save()
    return None


@extend_schema(methods=["GET"], responses={200: DraftSerializer(many=True)})
@extend_schema(methods=["POST"], request=DraftSerializer,
               responses={201: DraftSerializer, 400: BuilderErrorSerializer})
@api_view(["GET", "POST"])
@permission_classes([IsAuthenticated, IsAdmin])
def drafts(request):
    """Your own drafts. A draft may be half finished, so it is not checked."""
    if request.method == "GET":
        return Response(DraftSerializer(Draft.objects.filter(owner=request.user), many=True).data)
    if Draft.objects.filter(owner=request.user).count() >= MAX_DRAFTS:
        return _bad(f"You have {MAX_DRAFTS} drafts already. Delete one first.")
    draft = Draft(owner=request.user)
    if refused := _keep(draft, request.data):
        return refused
    return Response(DraftSerializer(draft).data, status=status.HTTP_201_CREATED)


@extend_schema(methods=["GET"], responses={200: DraftSerializer, 404: BuilderErrorSerializer})
@extend_schema(methods=["PUT"], request=DraftSerializer,
               responses={200: DraftSerializer, 400: BuilderErrorSerializer, 404: BuilderErrorSerializer})
@extend_schema(methods=["DELETE"], request=None, responses={204: None, 404: BuilderErrorSerializer})
@api_view(["GET", "PUT", "DELETE"])
@permission_classes([IsAuthenticated, IsAdmin])
def draft_detail(request, draft_id):
    draft = get_object_or_404(Draft, owner=request.user, pk=draft_id)
    if request.method == "DELETE":
        draft.delete()
        return Response(status=status.HTTP_204_NO_CONTENT)
    if request.method == "PUT" and (refused := _keep(draft, request.data)):
        return refused
    return Response(DraftSerializer(draft).data)
