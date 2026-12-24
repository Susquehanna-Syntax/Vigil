"""The technician's side of a RustDesk session (issue #97 phase 2).

Mounted at ``/api/v1/remote/rustdesk/``, next to the shell sessions at
``/api/v1/sessions/`` rather than inside them: a RustDesk session has no
websocket of ours, so it shares nothing but the permission with the kinds
``views.py`` serves. The agent's report is not here — it lives under
``/api/v1/agent/`` with the other agent endpoints.
"""
from django.urls import path

from . import rustdesk

urlpatterns = [
    path("sessions/", rustdesk.rustdesk_session_collection,
         name="rustdesk-session-collection"),
    path("sessions/<uuid:session_id>/", rustdesk.rustdesk_session_detail,
         name="rustdesk-session-detail"),
    path("sessions/<uuid:session_id>/end/", rustdesk.rustdesk_session_end,
         name="rustdesk-session-end"),
]
