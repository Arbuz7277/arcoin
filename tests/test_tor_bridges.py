"""Автомосты Tor: перебор наборов из pt_config.json, запоминание, отказ при падении Tor. Настоящий Tor не нужен — подставляется скрипт-«Tor»."""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

import tor

FAKE_TOR = r'''#!/usr/bin/env python3
import sys, re, time, os
rc = sys.argv[sys.argv.index("-f") + 1]
cfg = open(rc).read()
log = re.search(r"Log notice file (.+)", cfg).group(1)
work = os.environ.get("FAKE_WORK_BRIDGE", "")
def w(t): open(log, "a").write(t + chr(10))
w("Bootstrapped 0% (starting)")
if os.environ.get("FAKE_CRASH"):
    sys.stderr.write("[err] boom" + chr(10)); sys.exit(1)
ok = bool(work) and any(l.startswith("Bridge " + work) for l in cfg.splitlines())
w("Bootstrapped 100% (done)" if ok else "Bootstrapped 5% (conn)")
time.sleep(600)
'''

CONFIG = {"bridges": {
    "snowflake": ["snowflake 192.0.2.3:80 FP fingerprint=FP"],
    "obfs4": ["obfs4 1.1.1.1:443 AAAA cert=x iat-mode=0", "obfs4 2.2.2.2:443 BBBB cert=y iat-mode=0"],
    "meek-azure": ["meek_lite 192.0.2.18:80 url=https://x/ front=y"]}}


@unittest.skipIf(os.name == "nt", "поддельный Tor — shell/python-скрипт с shebang")
class AutoBridgeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        t, pt = self.root / "bundle" / "tor", self.root / "bundle" / "pluggable_transports"
        t.mkdir(parents=True)
        pt.mkdir()
        self.binary = t / "tor"
        self.binary.write_text(FAKE_TOR)
        self.binary.chmod(0o755)
        for n in ("lyrebird", "snowflake-client"):
            (pt / n).write_text("#!/bin/sh\n")
            (pt / n).chmod(0o755)
        (pt / "pt_config.json").write_text(json.dumps(CONFIG))
        self._saved = (tor.STALL_TIMEOUT, tor.BRIDGE_TIMEOUT, tor.BOOTSTRAP_TIMEOUT)
        tor.STALL_TIMEOUT, tor.BRIDGE_TIMEOUT, tor.BOOTSTRAP_TIMEOUT = 2.0, 4.0, 5.0
        for k in ("FAKE_CRASH", "FAKE_WORK_BRIDGE"):
            os.environ.pop(k, None)

    def tearDown(self):
        tor.STALL_TIMEOUT, tor.BRIDGE_TIMEOUT, tor.BOOTSTRAP_TIMEOUT = self._saved
        for k in ("FAKE_CRASH", "FAKE_WORK_BRIDGE"):
            os.environ.pop(k, None)
        self._tmp.cleanup()

    async def _launch(self, name: str, **kw):
        m = tor.TorManager(self.root / name, allow_download=False, progress=lambda s: None, **kw)
        try:
            return m, await m._launch(self.binary)
        finally:
            await m.stop()

    def test_default_sets_order_and_plugins_required(self):
        names = [n for n, _ in tor.default_bridge_sets(self.binary)]
        self.assertEqual(names, ["obfs4", "meek-azure", "snowflake"])
        (self.root / "bundle" / "pluggable_transports" / "snowflake-client").unlink()
        self.assertNotIn("snowflake", [n for n, _ in tor.default_bridge_sets(self.binary)])

    async def test_falls_back_to_bridges_and_remembers(self):
        os.environ["FAKE_WORK_BRIDGE"] = "snowflake"
        m, st = await self._launch("d")
        self.assertIsNotNone(st.socks)
        self.assertEqual(m.bridge_used, "snowflake")
        self.assertIn("ClientTransportPlugin snowflake exec", (self.root / "d" / "torrc").read_text())
        self.assertEqual((self.root / "d" / "tor-auto-bridge.txt").read_text().strip(), "snowflake")
        m2, st2 = await self._launch("d")           # второй старт: запомненный набор идёт первым
        self.assertIsNotNone(st2.socks)

    async def test_all_fail_reports_tried(self):
        m, st = await self._launch("d")
        self.assertIsNone(st.socks)
        self.assertIn("автомост", st.note)
        self.assertIn("snowflake", st.note)

    async def test_crash_does_not_try_bridges(self):
        os.environ["FAKE_CRASH"] = "1"
        m, st = await self._launch("d")
        self.assertIsNone(st.socks)
        self.assertIn("boom", st.note)
        self.assertNotIn("Bridge ", (self.root / "d" / "torrc").read_text())

    async def test_user_bridges_or_flag_disable_auto(self):
        os.environ["FAKE_WORK_BRIDGE"] = "snowflake"
        m, st = await self._launch("a", bridges=("obfs4 9.9.9.9:1 ZZ cert=q iat-mode=0",))
        self.assertFalse(m.auto_bridges)
        self.assertIsNone(st.socks)
        m, st = await self._launch("b", auto_bridges=False)
        self.assertIsNone(st.socks)


if __name__ == "__main__":
    unittest.main()
