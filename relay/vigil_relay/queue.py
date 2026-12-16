"""Per-tenant on-disk FIFO buffer for agent requests recorded while the uplink is down.

Frames are the same JSON objects the relay would have forwarded, so replay after
reconnect sends exactly what the agent asked. Nothing but the frame lives on disk;
file permissions are 0o600 inside a 0o700 directory.

Every limit that holds the buffer back is measured in bytes — one sender's share, the
queue total, and the size of a single frame. Frames differ by orders of magnitude (a
bare check-in against one carrying a full inventory), so a per-sender frame *count* let
one address hold hundreds of MiB and crowd every other agent out of the queue.

A frame costs ``frame_bytes(frame)``: the JSON written for it plus the newline that ends
the file. That is decided by the frame alone, so the same frame is charged the same
bytes as it arrives and as a restarted relay reads it again — no wall clock or random id
has any say, which is what makes a sender's share mean what ``PER_OWNER_BYTES`` says.
"""

import hashlib
import json
import os
import time
import uuid

#: What write() appends to a frame's JSON: the one byte of a queued file that is not the
#: frame itself, and all that comes back off when bytes are read from disk.
NEWLINE = len(b"\n")

NS_WIDTH = 20  # width of the zero-padded nanosecond field opening a frame name
_TAG = 12  # width of the hashed sender field that follows it
_AT_TAG = NS_WIDTH + 1
_ID = 32  # width of the random per-frame hex field that closes the name
_SUFFIX = ".json"

#: Width of a frame name. Every field is fixed-width, so the offsets above always hold:
#: billing reads a sender out of a name and must not land in someone's id instead.
_WIDTH = NS_WIDTH + 1 + _TAG + 1 + _ID + len(_SUFFIX)


def frame_bytes(frame: dict) -> int:
    """What a frame costs its sender — exactly the file this queue writes for it."""
    return len(json.dumps(frame).encode()) + NEWLINE


class DiskQueue:
    #: Bytes one sender may hold while the buffer itself has more room than that. A
    #: small share of the total, so no single address can fill the queue.
    PER_OWNER_BYTES = 4 * 1024 * 1024

    #: The largest frame worth buffering — well below ``max_body``, which a check-in's
    #: body is otherwise free to reach. A large host's check-in nears 1 MB and the
    #: frame base64-encodes it, so this leaves room for real ones.
    MAX_ITEM_BYTES = 2 * 1024 * 1024

    def __init__(self, dirpath: str, max_bytes: int, max_items: int) -> None:
        self.dirpath = dirpath
        self.max_bytes = max_bytes
        self.max_items = max_items
        # Bytes charged per sender tag, as frames come and go. A relay that restarts
        # takes them from the files on disk rather than trusting what it remembers.
        self._charge: dict[str, int] = {}
        self._loaded = False
        os.makedirs(dirpath, mode=0o700, exist_ok=True)

    def put(self, frame: dict, owner: str = "") -> bool:
        """Persist a frame, then trim until both limits hold. Eviction is by byte use —
        the heaviest sender first, oldest frame within that sender first — so one
        address cannot push every other agent's frames out of the buffer.

        Returns False, writing nothing, when the frame alone is larger than
        ``MAX_ITEM_BYTES`` or when it would leave its sender holding more than a share
        of the queue. Frames are refused outright rather than written and then trimmed
        away again: a sender at its limit never displaces anyone.
        """
        size = frame_bytes(frame)
        if size > min(self.MAX_ITEM_BYTES, self.max_bytes):
            return False
        tag = _tag(owner)
        self._ensure_loaded()
        # A sender's share is never smaller than one accepted frame, or a queue
        # configured below PER_OWNER_BYTES would buffer nothing at all.
        budget = max(size, min(self.PER_OWNER_BYTES, self.max_bytes))
        if self._charge.get(tag, 0) + size > budget:
            return False
        # Wall-clock, not monotonic: the monotonic clock restarts at boot, and the
        # queue has to keep its order across a relay restart.
        name = f"{time.time_ns():0{NS_WIDTH}d}-{tag}-{uuid.uuid4().hex}{_SUFFIX}"
        tmp = os.path.join(self.dirpath, name) + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(json.dumps(frame).encode() + b"\n")
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(self.dirpath, name))
        # From here the frame is its sender's, and so is whatever its arrival trims.
        self._charge[tag] = self._charge.get(tag, 0) + size
        self._trim()
        return True

    def items(self) -> list[str]:
        """Queued frame paths, oldest first."""
        return [os.path.join(self.dirpath, name) for name in self._names()]

    def owner_bytes(self, owner: str) -> int:
        """What one sender holds, in the bytes ``put`` charges it."""
        self._ensure_loaded()
        return self._charge.get(_tag(owner), 0)

    def usage(self) -> int:
        """Bytes the queue holds, counted the way both limits count them."""
        self._ensure_loaded()
        return sum(self._charge.values())

    def load(self, path: str) -> dict:
        with open(path) as fh:
            return json.load(fh)

    def drop(self, path: str) -> None:
        """Remove a frame and unbills its sender for it. Replay calls this once a frame
        is acknowledged, so what is queued and what is charged stay one fact."""
        name = os.path.basename(path)
        if self._loaded and _is_frame(name):
            stored = os.path.join(self.dirpath, name)
            # Unbilled by the frame's own bytes: one whose file replay has already
            # taken was billed at write time and owes nothing more here.
            owed = frame_bytes_here(stored) + NEWLINE if os.path.exists(stored) else 0
            payer = _owner(name)
            self._charge[payer] = max(0, self._charge.get(payer, 0) - owed)
        try:
            os.remove(path)
        except FileNotFoundError:
            pass

    def _ensure_loaded(self) -> None:
        if not self._loaded:
            self._reload()
            self._loaded = True

    def _reload(self) -> None:
        """Charge a queue read from disk what its frames cost, per sender. A file is its
        frame's JSON plus ``NEWLINE`` and nothing else, so these are the very bytes that
        ``put`` charged when each frame went in."""
        charge: dict[str, int] = {}
        for name in self._names():
            stored = os.path.join(self.dirpath, name)
            if not os.path.exists(stored):
                continue  # replay took it between listing the directory and now
            sender = _owner(name)
            charge[sender] = charge.get(sender, 0) + frame_bytes_here(stored) + NEWLINE
        self._charge = charge

    def _trim(self) -> None:
        """Drop frames until the queue is back inside both limits. The sender with the
        largest share loses first; within one sender the oldest frame goes first, so
        replay order and every other sender survive."""
        names = self._names()
        total = sum(self._charge.values())
        while names and (len(names) > self.max_items or total > self.max_bytes):
            # Ties between senders go to the oldest frame: names sort oldest first
            # because their nanosecond field is zero-padded.
            heaviest = max(self._charge.get(_owner(n), 0) for n in names)
            victim = next(
                n for n in names if self._charge.get(_owner(n), 0) == heaviest
            )
            stored = os.path.join(self.dirpath, victim)
            owed = frame_bytes_here(stored) + NEWLINE
            total -= owed
            payer = _owner(victim)
            self._charge[payer] = max(0, self._charge.get(payer, 0) - owed)
            names.remove(victim)
            try:
                os.remove(stored)
            except FileNotFoundError:
                pass

    def _names(self) -> list[str]:
        """Names of the frames on disk, oldest first. The in-progress write of a put is
        named ``<frame>.tmp`` and never counts as one; neither does anything whose width
        is not ours, such as a file someone else left in here."""
        try:
            return sorted(n for n in os.listdir(self.dirpath) if _is_frame(n))
        except FileNotFoundError:
            return []


def frame_bytes_here(path: str) -> int:
    """The bytes of the frame stored at ``path``, its trailing newline aside. Same
    measure as ``frame_bytes``, applied to a frame already on disk."""
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0
    return max(0, size - NEWLINE)


def _is_frame(name: str) -> bool:
    """Whether a directory entry is one of our frames."""
    return len(name) == _WIDTH and name.endswith(_SUFFIX)


def _owner(name: str) -> str:
    """The sender field of a frame name — the tag, not a slice of its id."""
    return name[_AT_TAG : _AT_TAG + _TAG]


def _tag(owner: str) -> str:
    return hashlib.sha256(owner.encode()).hexdigest()[:_TAG]
