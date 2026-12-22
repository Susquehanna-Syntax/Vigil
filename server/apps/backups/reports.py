"""Reading and storing what a backup tool reports."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets

from django.db import transaction
from django.utils.timezone import now

from .models import BackupJob

_BEARER = re.compile(r"Bearer ([A-Za-z0-9_-]{20,128})", re.IGNORECASE)


def new_token() -> tuple[str, str]:
    """A token to show once, and the hash to keep."""
    token = "vbj_" + secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def job_for(job_id, authorization: str) -> BackupJob | None:
    """The job this token belongs to. An unknown job and a wrong token are the same None."""
    match = _BEARER.fullmatch(authorization.strip())
    job = BackupJob.objects.filter(pk=job_id).first()
    kept = job.token_hash if job else ""
    given = hash_token(match[1]) if match else ""
    return job if hmac.compare_digest(kept, given) and kept else None


def clean_message(value) -> str:
    """One line of plain text. A long one is cut: refusing it would lose a failure."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\s]+", " ", str(value or ""))[:500].strip()


def store(job: BackupJob, status: str, message: str, finished_at=None) -> bool:
    """Keep a report. False when it is about a run older than the newest one known."""
    at = now()
    finished = min(finished_at or at, at)
    with transaction.atomic():
        job = BackupJob.objects.select_for_update().get(pk=job.pk)
        if job.last_finished_at and finished < job.last_finished_at:
            return False
        job.last_finished_at, job.last_report_at = finished, at
        job.last_status, job.last_message = status, message
        if status == BackupJob.Status.SUCCESS:
            job.last_success_at = finished
        job.save(update_fields=["last_finished_at", "last_report_at", "last_status",
                                "last_message", "last_success_at"])
    return True
