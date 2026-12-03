"""Offline buffer semantics: FIFO order, byte budgets per sender, atomic writes."""

import hashlib
import json
import os
import tempfile
import unittest

from vigil_relay.queue import NEWLINE, DiskQueue, frame_bytes


class DiskQueueTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        # One directory per queue: a shared one lets frames left by an earlier
        # test decide what a later one sees.
        self.dirpath = os.path.join(self._tmp.name, "queue")
        self.addCleanup(self._tmp.cleanup)

    def queue(self, max_bytes=50 * 1024 * 1024, max_items=10_000):
        return DiskQueue(self.dirpath, max_bytes, max_items)

    def test_put_items_load_drop_in_order(self):
        q = self.queue()
        first = {"t": "req", "id": 1}
        second = {"t": "req", "id": 2}
        self.assertTrue(q.put(first))
        self.assertTrue(q.put(second))
        paths = q.items()
        self.assertEqual(len(paths), 2)
        # Names sort by nanosecond timestamp: oldest first.
        self.assertEqual(q.load(paths[0])["id"], 1)
        q.drop(paths[0])
        self.assertEqual(len(q.items()), 1)
        q.drop(paths[0])  # idempotent
        self.assertEqual(len(q.items()), 1)

    def test_frame_round_trips_unchanged(self):
        frame = {
            "method": "POST",
            "headers": {"Authorization": "Bearer x"},
            "body": "e30=",
        }
        q = self.queue()
        q.put(frame)
        self.assertEqual(q.load(q.items()[0]), frame)

    def test_file_mode_is_owner_only(self):
        q = self.queue()
        q.put({"t": "req"})
        for path in q.items():
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(self.dirpath).st_mode & 0o777, 0o700)

    def test_no_partial_files_left_behind(self):
        q = self.queue()
        q.put({"t": "req"})
        self.assertFalse([n for n in os.listdir(self.dirpath) if n.endswith(".tmp")])

    def test_a_frame_costs_the_file_written_for_it(self):
        # What the queue charges is a property of the frame, not of where or when it
        # landed: same number as the file on disk, as frame_bytes gives it, and as the
        # queue reads back after a restart.
        q = self.queue()
        frames = [{"t": "req"}, {"pad": "x" * 5_000}, {"body": "y" * 90_000}]
        for frame in frames:
            q.put(dict(frame), owner="one")
        self.assertEqual(
            [os.path.getsize(p) for p in q.items()], [frame_bytes(f) for f in frames]
        )
        self.assertEqual(q.usage(), sum(frame_bytes(f) for f in frames))

    def test_total_bytes_evict_oldest_first(self):
        # One sender per frame: no sender is heavier than another, so the queue's own
        # byte limit is what trims, and it trims oldest.
        q = self.queue(max_bytes=2_800, max_items=10_000)
        posted = []
        for i in range(5):
            frame = {"pad": "x" * 900, "i": i}
            self.assertTrue(q.put(frame, owner=str(i)))
            posted.append(frame)
        self.assertGreater(frame_bytes(posted[0]) * 4, q.max_bytes)
        self.assertLess(frame_bytes(posted[0]) * 3, q.max_bytes)
        self.assertEqual([_load(p)["i"] for p in q.items()], [2, 3, 4])

    def test_item_count_evicts_even_under_the_byte_cap(self):
        # The other limit, same shape: frames small enough that no byte budget of any
        # kind bites — none of them from the same address twice, and the whole lot fits
        # the queue with room to spare. Only the item count can trim; it trims oldest.
        q = self.queue(max_bytes=10**9, max_items=3)
        for i in range(5):
            self.assertTrue(q.put({"i": i}, owner=str(i)))
        held = sum(frame_bytes({"i": i}) for i in range(5))
        self.assertLess(held, q.max_bytes)
        self.assertEqual([_load(p)["i"] for p in q.items()], [2, 3, 4])

    def test_a_missing_dir_and_strays_are_not_frames(self):
        # A queue read from a directory that was never created, and one holding a
        # file its put() could not have written: neither yields an item to replay.
        missing = DiskQueue(os.path.join(self.dirpath, "gone"), 10**6, 10)
        self.assertEqual(missing.items(), [])
        q = self.queue()
        self.assertTrue(q.put({"t": "req"}, owner="one"))
        stray = os.path.join(self.dirpath, "left-behind.json")
        with open(stray, "w") as fh:
            fh.write("{}")
        real = q.items()
        self.assertNotIn(stray, real)
        self.assertEqual(len(real), 1)


class SenderBudgetTests(unittest.TestCase):
    """The queue's limits are byte budgets, per sender and in total. A frame-count
    quota lets one address hold hundreds of MiB; a byte-based one does not."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dirpath = os.path.join(self._tmp.name, "queue")
        self.addCleanup(self._tmp.cleanup)

    def queue(self, max_bytes=50 * 1024 * 1024, max_items=10_000):
        return DiskQueue(self.dirpath, max_bytes, max_items)

    # 1. The issue's repro -------------------------------------------------------

    def test_five_large_checkins_leave_the_honest_frames_alone(self):
        # 200 honest frames queued at the default limits, then one address posts
        # five check-ins with a body up to max_body (10 MiB).
        q = self.queue()
        for i in range(200):
            self.assertTrue(q.put({"t": "req", "i": i}, owner=f"198.51.100.{i}"))
        before = list(q.items())
        for _ in range(5):  # one check-in per round, body at the relay's max_body
            self.assertFalse(q.put(_body(10 * 1024 * 1024), owner="203.0.113.9"))
        self.assertEqual(q.items(), before)
        # Five large frames from one address stay in that sender's share and cost
        # no one else anything.
        for _ in range(5):
            self.assertTrue(q.put(_body(DiskQueue.PER_OWNER_BYTES // 8), owner="203.0.113.9"))
        kept = [p for p in q.items() if not _tagged(p, "203.0.113.9")]
        self.assertEqual(kept, before)
        self.assertEqual(len(q.items()), 205)

    def test_many_senders_all_keep_their_frames(self):
        # About twenty addresses were enough to exhaust the old item cap; senders
        # capped by bytes leave room for far more of them at the same time.
        q = self.queue()
        frame = _body(DiskQueue.PER_OWNER_BYTES // 100)
        for sender in range(200):
            for _ in range(5):
                self.assertTrue(q.put(dict(frame), owner=f"198.51.100.{sender}"))
        self.assertEqual(len(q.items()), 1000)

    # 2. The item cap ------------------------------------------------------------

    def test_a_frame_over_the_item_cap_is_never_written(self):
        q = self.queue()
        self.assertLess(DiskQueue.MAX_ITEM_BYTES, 10 * 1024 * 1024)
        for size in (DiskQueue.MAX_ITEM_BYTES + 1, 7 * 1024 * 1024):
            self.assertFalse(q.put({"body": "x" * size}, owner="198.51.100.7"))
        self.assertEqual(q.items(), [])

    def test_a_frame_at_the_item_cap_is_buffered(self):
        q = self.queue()
        frame = _body(DiskQueue.MAX_ITEM_BYTES)
        self.assertEqual(frame_bytes(frame), DiskQueue.MAX_ITEM_BYTES)
        self.assertTrue(q.put(frame, owner="198.51.100.7"))
        self.assertEqual(q.owner_bytes("198.51.100.7"), DiskQueue.MAX_ITEM_BYTES)

    def test_a_frame_over_the_queue_total_is_refused(self):
        # The item cap is not the only thing that can refuse: nothing larger than
        # the whole buffer is worth writing into it.
        q = self.queue(max_bytes=20_000, max_items=10)
        self.assertFalse(q.put(_body(20_001), owner="only"))
        self.assertEqual(q.items(), [])

    # 3. The sender's byte share -------------------------------------------------

    def test_a_sender_is_limited_by_bytes_not_frame_count(self):
        # 600 check-ins from one address used to stop at a quota of 500; the same
        # frames are nowhere near that address's byte share.
        q = self.queue(max_bytes=10**9, max_items=10_000)
        for i in range(600):
            frame = {"t": "req", "i": i}
            self.assertTrue(q.put(frame, owner="198.51.100.1"))
            self.assertEqual(q.load(q.items()[-1]), frame)
        self.assertLess(q.owner_bytes("198.51.100.1"), DiskQueue.PER_OWNER_BYTES // 2)
        self.assertEqual(len(q.items()), 600)

    def test_a_sender_stops_at_its_byte_share(self):
        # Frames sized so eight of them fill the share exactly: one byte more is
        # refused, and refusing evicts nothing that is already queued.
        q = self.queue(max_bytes=10**9, max_items=10_000)
        unit = DiskQueue.PER_OWNER_BYTES // 8
        frame = _body(unit)
        for _ in range(8):
            self.assertTrue(q.put(dict(frame), owner="203.0.113.5"))
        self.assertEqual(q.owner_bytes("203.0.113.5"), unit * 8)
        before = list(q.items())
        self.assertFalse(q.put({"body": "z"}, owner="203.0.113.5"))
        self.assertEqual(q.items(), before)
        # A sender at its limit still leaves the queue to everyone else.
        self.assertTrue(q.put(dict(frame), owner="198.51.100.4"))
        self.assertEqual(q.owner_bytes("198.51.100.4"), unit)

    def test_a_refused_frame_evicts_nothing_of_anyones(self):
        q = self.queue(max_bytes=10**9, max_items=10_000)
        for i in range(20):
            self.assertTrue(q.put({"i": i}, owner=f"honest-{i}"))
        before = list(q.items())
        frame = _body(DiskQueue.PER_OWNER_BYTES)
        for _ in range(4):  # the first fills its share, the rest are refused
            q.put(dict(frame), owner="203.0.113.9")
        kept = [p for p in q.items() if not _tagged(p, "203.0.113.9")]
        self.assertEqual(kept, before)
        self.assertLessEqual(q.owner_bytes("203.0.113.9"), DiskQueue.PER_OWNER_BYTES)

    def test_a_small_queue_still_holds_one_frame(self):
        # A sender's share is never smaller than one accepted frame, or a queue
        # configured below PER_OWNER_BYTES would buffer nothing at all. The two
        # larger frames are refused on size alone; the last fits the total exactly.
        q = self.queue(max_bytes=20_000, max_items=1)
        for size in (50_000, 25_000, 20_000):
            self.assertTrue(q.put(_body(size), owner="only") is (size == 20_000))
        self.assertEqual(len(q.items()), q.max_items)

    # 4. Eviction order ----------------------------------------------------------

    def test_eviction_takes_the_heaviest_sender_first(self):
        q = self.queue(max_bytes=600_000, max_items=10_000)
        light = [{"i": i} for i in range(4)]
        for frame in light:
            self.assertTrue(q.put(dict(frame), owner="198.51.100.4"))
        # Two of these push the queue past its total and stay inside their own
        # sender's share, so trimming has to reach for them, not for the small ones.
        self.assertTrue(q.put(_body(300_000), owner="203.0.113.9"))
        self.assertTrue(q.put(_body(300_000), owner="203.0.113.9"))
        kept = [_load(p) for p in q.items()]
        self.assertLessEqual(sum(frame_bytes(f) for f in kept), q.max_bytes)
        # Every honest frame is still queued; the heavy sender lost its own oldest.
        self.assertEqual([f for f in kept if "i" in f], light)

    def test_eviction_within_one_sender_is_fifo(self):
        # One address, frames it may hold only two of at a time: each new frame is
        # accepted and the oldest of its own goes — replay's promised order, decided
        # inside one sender rather than by comparison with anyone else. The queue's
        # total is what forces the choice, since these frames stay far under its share.
        q = self.queue(max_bytes=DiskQueue.PER_OWNER_BYTES // 2, max_items=10_000)
        posted = []
        for _ in range(4):
            accepted = q.put(_body(DiskQueue.PER_OWNER_BYTES // 8), owner="single")
            if not accepted:  # the byte share is reached; nothing further is queued
                break
            posted.append(q.items()[-1])
        self.assertEqual(q.max_bytes, DiskQueue.PER_OWNER_BYTES // 2)
        self.assertGreater(len(posted), 2)  # trimming happened
        self.assertEqual(q.items(), posted[len(posted) - len(q.items()) :])

    # 5. Accounting --------------------------------------------------------------

    def test_owner_bytes_counts_one_sender_only(self):
        q = self.queue()
        first = {"a": 1}
        second = {"bb": 22, "pad": "x" * 500}
        q.put(dict(first), owner="203.0.113.1")
        q.put(dict(second), owner="203.0.113.2")
        self.assertEqual(q.owner_bytes("203.0.113.1"), frame_bytes(first))
        self.assertEqual(q.owner_bytes("203.0.113.2"), frame_bytes(second))
        self.assertEqual(q.owner_bytes("nobody-here"), 0)
        self.assertEqual(q.usage(), frame_bytes(first) + frame_bytes(second))

    def test_a_reload_of_the_queue_charges_each_frame_the_same(self):
        # A restart must not change what anybody owes: bytes are re-read off each file,
        # which holds exactly the JSON charged for it plus a trailing newline.
        q = self.queue()
        frames = [_body(1_000), {"t": "req"}, _body(9_000)]
        for frame in frames:
            self.assertTrue(q.put(dict(frame), owner="one"))
        again = DiskQueue(self.dirpath, q.max_bytes, q.max_items)
        charged = sum(frame_bytes(f) for f in frames)
        self.assertEqual(again.usage(), charged)
        self.assertEqual(again.owner_bytes("one"), charged)
        self.assertEqual(again.items(), q.items())

    def test_a_foreign_or_half_written_entry_is_not_a_frame(self):
        # Whatever else ends up in the directory — another relay's leftovers, a write
        # caught mid-flight — is not replayed and not billed to anyone.
        missing = DiskQueue(os.path.join(self.dirpath, "absent"), 10**6, 10)
        self.assertEqual(missing.items(), [])
        q = self.queue()
        real = q.put({"t": "req"}, owner="one")
        self.assertTrue(real)
        for stray in ("left-behind.json", "notes.txt", "stray-frame.json.tmp"):
            with open(os.path.join(self.dirpath, stray), "w") as fh:
                fh.write("{}")
        self.assertEqual(len(q.items()), 1)
        self.assertEqual(q.usage(), frame_bytes({"t": "req"}))

    def test_replay_unbills_a_sender_for_the_frames_it_takes(self):
        # A sender whose share filled up gets room back as replay acknowledges its
        # frames: billing follows the files, so it is not left locked out over traffic
        # that has long since been forwarded. The queue's total stays out of the way —
        # these frames are small next to what one address may hold.
        q = self.queue(max_bytes=10**9, max_items=10_000)
        frame = _body(DiskQueue.PER_OWNER_BYTES // 8)
        for _ in range(8):
            self.assertTrue(q.put(dict(frame), owner="203.0.113.5"))
        self.assertFalse(q.put(dict(frame), owner="203.0.113.5"))  # share is full
        for path in q.items()[:4]:  # replay acknowledges the oldest four
            q.drop(path)
        self.assertEqual(q.owner_bytes("203.0.113.5"), frame_bytes(frame) * 4)
        for _ in range(4):  # that room is available to it again
            self.assertTrue(q.put(dict(frame), owner="203.0.113.5"))
        self.assertFalse(q.put(dict(frame), owner="203.0.113.5"))

    def test_no_sender_holds_more_than_its_share_after_the_fact(self):
        # The property the fix is about, over a mixed lot of senders and sizes
        # rather than one hand-built case.
        q = self.queue(max_bytes=100_000, max_items=50)
        for i in range(60):
            q.put(_body(500 + 900 * (i % 5)), owner=f"203.0.113.{i % 7}")
        self.assertLessEqual(q.usage(), q.max_bytes)
        self.assertLessEqual(len(q.items()), q.max_items)
        for i in range(7):
            held = q.owner_bytes(f"203.0.113.{i}")
            self.assertLessEqual(held, DiskQueue.PER_OWNER_BYTES)


def _tagged(path: str, owner: str) -> bool:
    tag = hashlib.sha256(owner.encode()).hexdigest()[:12]
    return os.path.basename(path).split("-")[1:2] == [tag]


def _body(charged: int) -> dict:
    """A ``{"body": ...}`` frame that costs exactly ``charged`` bytes — the unit every
    budget in the queue is written in."""
    return {"body": "x" * (charged - len(json.dumps({"body": ""})) - NEWLINE)}


def _load(path: str) -> dict:
    with open(path) as fh:
        return json.load(fh)


if __name__ == "__main__":
    unittest.main()


class RealFrameSizeTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.q = DiskQueue(os.path.join(self._tmp.name, "q"), 50 * 1024 * 1024, 10_000)

    def test_a_large_hosts_checkin_is_still_buffered(self):
        # A big host's check-in nears 1 MB; the frame carries it base64-encoded.
        body = "A" * (4 * ((1_000_000 + 2) // 3))
        self.assertTrue(self.q.put({"method": "POST", "body": body}, owner="10.0.0.5"))

    def test_dropping_a_frame_already_gone_leaves_the_charge_alone(self):
        self.assertTrue(self.q.put(_body(1000), owner="10.0.0.6"))
        path = self.q.items()[0]
        os.remove(path)
        before = self.q.owner_bytes("10.0.0.6")
        self.q.drop(path)
        self.assertEqual(self.q.owner_bytes("10.0.0.6"), before)
