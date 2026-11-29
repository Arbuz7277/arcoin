import random
import tempfile
import unittest
from pathlib import Path

import netguard as ng


class Clock:
    def __init__(self, t=1_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class TokenBucketTest(unittest.TestCase):
    def test_take_refill_and_wait(self):
        clock = Clock()
        b = ng.TokenBucket(10, 20, now=clock)
        self.assertTrue(b.take(20))
        self.assertFalse(b.take(1))
        self.assertAlmostEqual(b.wait_time(5), 0.5)
        clock.t += 1
        self.assertTrue(b.take(10))
        clock.t += 100
        self.assertTrue(b.take(20))            # ёмкость ограничивает накопление
        self.assertFalse(b.take(1))

    def test_drain_goes_negative(self):
        clock = Clock()
        b = ng.TokenBucket(10, 10, now=clock)
        b.drain(30)
        self.assertLess(b.tokens, 0)
        self.assertAlmostEqual(b.wait_time(0), 2.0)


class BanListTest(unittest.TestCase):
    def test_ban_expiry_and_whitelist(self):
        clock = Clock()
        bans = ng.BanList(now=clock, whitelist=frozenset({"10.0.0.9"}))
        self.assertTrue(bans.ban("1.2.3.4", 60))
        self.assertTrue(bans.is_banned("1.2.3.4"))
        self.assertFalse(bans.ban("10.0.0.9", 60))
        self.assertFalse(bans.is_banned("10.0.0.9"))
        clock.t += 61
        self.assertFalse(bans.is_banned("1.2.3.4"))
        self.assertEqual(len(bans), 0)

    def test_size_cap_evicts_oldest(self):
        clock = Clock()
        bans = ng.BanList(now=clock, max_entries=3)
        for i, h in enumerate(("a", "b", "c", "d")):
            bans.ban(h, 100 + i)
        self.assertEqual(len(bans), 3)
        self.assertFalse(bans.is_banned("a"))

    def test_persistence(self):
        clock = Clock()
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "bans.json"
            bans = ng.BanList(now=clock)
            bans.ban("1.1.1.1", 1000)
            bans.ban("2.2.2.2", 5)
            clock.t += 10
            bans.save(path)
            fresh = ng.BanList(now=clock)
            fresh.load(path)
            self.assertTrue(fresh.is_banned("1.1.1.1"))
            self.assertFalse(fresh.is_banned("2.2.2.2"))
            (Path(d) / "bad.json").write_text("not json")
            fresh.load(Path(d) / "bad.json")      # мусор в файле не роняет
            self.assertEqual(len(fresh), 0)


class GroupTest(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(ng.group_of("8.8.4.4"), ng.group_of("8.8.200.1"))
        self.assertNotEqual(ng.group_of("8.8.4.4"), ng.group_of("8.9.4.4"))
        self.assertEqual(ng.group_of("::ffff:8.8.4.4"), ng.group_of("8.8.4.4"))
        self.assertEqual(ng.group_of("2001:db8:1::1"), ng.group_of("2001:db8:ffff::2"))

    def test_routable(self):
        self.assertTrue(ng.is_routable("8.8.8.8"))
        for h in ("127.0.0.1", "10.1.2.3", "192.168.0.1", "169.254.1.1", "::1", "garbage"):
            self.assertFalse(ng.is_routable(h))


class AddrManagerTest(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.am = ng.AddrManager(now=self.clock, rng=random.Random(1), max_size=50, max_per_source=5, max_per_group=3)

    def test_rejects_private_and_bad_ports(self):
        self.assertFalse(self.am.add("192.168.1.1", 28333, int(self.clock.t)))
        self.assertFalse(self.am.add("8.8.8.8", 0, int(self.clock.t)))
        self.assertFalse(self.am.add("8.8.8.8", 70000, int(self.clock.t)))
        self.assertFalse(self.am.add("not-an-ip", 1000, int(self.clock.t)))
        self.assertTrue(self.am.add("8.8.8.8", 28333, int(self.clock.t)))

    def test_allow_private_flag(self):
        am = ng.AddrManager(allow_private=True, now=self.clock)
        self.assertTrue(am.add("127.0.0.1", 28333, int(self.clock.t)))

    def test_future_timestamps_are_not_trusted(self):
        self.am.add("8.8.8.8", 1000, int(self.clock.t) + 10**7, "src")
        info = self.am.get(("8.8.8.8", 1000))
        self.assertLess(info.last_seen, self.clock.t)

    def test_per_source_limit_against_poisoning(self):
        accepted = sum(self.am.add(f"{20 + i}.0.0.1", 1000, int(self.clock.t), "evil") for i in range(30))
        self.assertEqual(accepted, 5)
        self.assertTrue(self.am.add("99.0.0.1", 1000, int(self.clock.t), "honest"))

    def test_per_group_limit(self):
        accepted = sum(self.am.add(f"30.1.0.{i}", 1000, int(self.clock.t), f"s{i}") for i in range(1, 10))
        self.assertEqual(accepted, 3)

    def test_size_cap(self):
        for i in range(200):
            self.am.add(f"{(i % 200) + 11}.{i % 250}.0.1", 1000, int(self.clock.t), f"s{i}")
        self.assertLessEqual(len(self.am), 50)

    def test_select_respects_groups_and_retries(self):
        self.am.add("40.1.0.1", 1000, int(self.clock.t), "a")
        self.am.add("41.1.0.1", 1000, int(self.clock.t), "b")
        for _ in range(20):
            info = self.am.select({ng.group_of("40.1.0.1")})
            self.assertEqual(info.host, "41.1.0.1")
        self.assertIsNone(self.am.select({ng.group_of("40.1.0.1"), ng.group_of("41.1.0.1")}))
        self.am.mark_attempt("41.1.0.1", 1000)
        self.assertIsNone(self.am.select({ng.group_of("40.1.0.1")}))     # только что пробовали
        self.clock.t += 5000
        self.assertIsNotNone(self.am.select({ng.group_of("40.1.0.1")}))

    def test_sample_and_persistence(self):
        self.am.add("50.1.0.1", 1000, int(self.clock.t), "a")
        self.am.mark_success("50.1.0.1", 1000)
        self.assertEqual(len(self.am.sample()), 1)
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "peers.json"
            self.am.save(path)
            fresh = ng.AddrManager(now=self.clock)
            fresh.load(path)
            self.assertIn(("50.1.0.1", 1000), fresh)
            self.assertGreater(fresh.get(("50.1.0.1", 1000)).last_success, 0)
