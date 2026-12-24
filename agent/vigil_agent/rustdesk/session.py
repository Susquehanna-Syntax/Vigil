"""The agent's half of a session: from the ticket to the last report.

The server keeps the state. Every few seconds the agent reports ``running`` and
reads the state from the answer, so a session the technician ended, or a host that
was revoked, stops here too.
"""

import base64
import json
import logging
import queue
import threading
import time
from pathlib import Path

import requests
from nacl.exceptions import CryptoError
from nacl.public import SealedBox

from ..agentkey import load_or_create
from ..client import agent_request_headers
from . import client, launch

logger = logging.getLogger("vigil.rustdesk")

_STATE_PATH = "/api/v1/agent/rustdesk/sessions/{sid}/state/"
REPORT_SECONDS = 5
#: How long a session goes on without an answer from the server. Shorter than the
#: three minutes after which the server gives the session up.
UNHEARD_SECONDS = 60
MAX_SECONDS = 8 * 3600
_STOP_SECONDS = 15
_OVER = frozenset({"ended", "refused", "expired", "failed"})
_EVENTS = _OVER - {"expired"} | {"consented", "connected"}

#: One screen, one session.
_busy = threading.Lock()


class Over(Exception):
    """The server says, by its answer or its silence, that this session is over."""


class Session:
    http = requests

    def __init__(self, config, ticket: dict):
        self.config = config
        self.ticket = ticket
        self.sid = str(ticket["sid"])
        self._heard = time.monotonic()

    def run(self) -> None:
        if not _busy.acquire(blocking=False):
            self._last_word("failed", "another remote control session is open")
            return
        try:
            self._run()
        except Over as exc:
            logger.info("RustDesk session %s is over: %s", self.sid, exc)
        except Exception as exc:  # noqa: BLE001 — the technician is waiting for a reason
            logger.warning("RustDesk session %s failed: %s", self.sid, exc)
            self._last_word("failed", str(exc))
        finally:
            _busy.release()

    def _run(self) -> None:
        job = {"id": self.ticket["rd_id"], "password": self._password(),
               "relay": self.ticket["rd_relay"], "key": self.ticket["rd_key"],
               "by": self.ticket["rd_by"]}
        job["client"] = str(client.ensure(self.config.rustdesk))
        self._report("running")         # the download may have outlasted the session
        helper = launch.start(self.sid)
        try:
            helper.stdin.write(json.dumps(job).encode() + b"\n")
            helper.stdin.flush()
            self._follow(helper)
        finally:
            self._stop(helper)

    def _password(self) -> str:
        """Encrypted to this agent's key: every relay on the way sees the ticket."""
        key = load_or_create(Path(self.config.data_dir)).to_curve25519_private_key()
        try:
            return SealedBox(key).decrypt(
                base64.b64decode(self.ticket["rd_password_sealed"])).decode()
        except (CryptoError, ValueError) as exc:
            raise RuntimeError("the password was not encrypted to this agent's key") from exc

    def _follow(self, helper) -> None:
        """Pass on what the helper says until it, or the server, is done."""
        said: queue.Queue = queue.Queue()
        threading.Thread(target=_read, args=(helper.stdout, said), daemon=True).start()
        until = time.monotonic() + MAX_SECONDS
        while True:
            try:
                event = said.get(timeout=REPORT_SECONDS)
            except queue.Empty:
                if time.monotonic() >= until:
                    self._last_word("ended", "time limit")
                    return
                self._report("running")
                continue
            if event is None:
                raise RuntimeError("the session's program stopped")
            state, reason = event
            logger.info("RustDesk session %s (%s): %s %s", self.sid, self.ticket["rd_by"],
                        state, reason)
            if state in _OVER:
                self._last_word(state, reason)
                return
            self._report(state, reason, must_arrive=True)

    def _report(self, state: str, reason: str = "", must_arrive: bool = False) -> None:
        """Tell the server. Raises Over when it no longer holds this session, or has
        not answered for too long."""
        while True:
            try:
                resp = self._post(state, reason)
            except requests.RequestException as exc:
                logger.debug("RustDesk report did not arrive: %s", exc)
                resp = None
            if resp is not None and resp.status_code < 500 and resp.status_code != 429:
                if resp.status_code != 200:
                    raise Over(f"the server answered {resp.status_code}")
                self._heard = time.monotonic()
                if resp.json().get("state") in _OVER:
                    raise Over("ended on the server")
                return
            if time.monotonic() - self._heard >= UNHEARD_SECONDS:
                raise Over("the server cannot be reached")
            if not must_arrive:
                return
            time.sleep(1)

    def _last_word(self, state: str, reason: str) -> None:
        try:
            self._post(state, reason)
        except requests.RequestException as exc:
            # The server ends the session itself when the reports stop.
            logger.warning("could not report RustDesk session %s as %s: %s",
                           self.sid, state, exc)

    def _post(self, state: str, reason: str):
        url = self.config.server_url.rstrip("/") + _STATE_PATH.format(sid=self.sid)
        body = json.dumps({"state": state, "reason": reason[:120]}).encode()
        headers = {**agent_request_headers(self.config, "POST", url, body),
                   "Content-Type": "application/json"}
        return self.http.post(url, data=body, headers=headers, timeout=(5, 15),
                              allow_redirects=False)

    @staticmethod
    def _stop(helper) -> None:
        """Closing its input asks the helper to clean up; the rest makes sure that
        nothing is left that would still let someone in."""
        try:
            helper.stdin.close()
        except OSError:
            pass        # it is already gone
        try:
            if not helper.wait(_STOP_SECONDS):
                helper.kill()
        finally:
            client.kill_running()


def _read(stream, said: queue.Queue) -> None:
    """The helper runs as the person at the screen, so its words are only looked up,
    never trusted to be well formed."""
    try:
        with stream:
            while line := stream.readline(4096):
                try:
                    event = json.loads(line)
                    if event["state"] in _EVENTS:
                        said.put((event["state"], str(event["reason"])))
                except (ValueError, KeyError, TypeError):
                    logger.debug("ignored a line from the RustDesk helper")
    except (OSError, ValueError):
        pass            # closed under us: the same as the end of it
    said.put(None)
