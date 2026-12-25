import pathlib, sys, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import app
app.DEMO = True

class TestValidation(unittest.TestCase):
    def test_pool_plan_ok(self):
        plan, err = app.pool_plan({"name": "tank", "fs": "zfs", "layout": "mirror", "disks": "sdb sdc"})
        self.assertIsNone(err); self.assertEqual(plan["mountpoint"], "/srv/tank")
    def test_pool_plan_needs_disks(self):
        _p, err = app.pool_plan({"name": "tank", "fs": "zfs", "layout": "raidz1", "disks": "sdb sdc"})
        self.assertIn("at least 3", err)
    def test_pool_plan_rejects_injection(self):
        _p, err = app.pool_plan({"name": "tank;rm", "fs": "zfs", "layout": "single", "disks": "sdb"})
        self.assertIsNotNone(err)
        _p, err = app.pool_plan({"name": "tank", "fs": "zfs", "layout": "single", "disks": "sdb;id"})
        self.assertIsNotNone(err)
    def test_zfs_commands_compression(self):
        plan, _ = app.pool_plan({"name": "tank", "fs": "zfs", "layout": "mirror", "disks": "sdb sdc"})
        cmd = app.pool_commands(plan)[0]
        self.assertIn("compression=lz4", cmd); self.assertIn("mirror", cmd)
    def test_btrfs_commands_zstd(self):
        plan, _ = app.pool_plan({"name": "photos", "fs": "btrfs", "layout": "single", "disks": "sdd"})
        cmds = app.pool_commands(plan)
        self.assertTrue(any("compress=zstd:3" in " ".join(c) for c in cmds))
    def test_demo_auth(self):
        self.assertEqual(app.authenticate("demo", "demo")[0], "admin")
        self.assertEqual(app.authenticate("demo", "wrong"), (None, None))
    def test_demo_overview(self):
        data = app.overview()
        self.assertTrue(data["demo"]); self.assertGreaterEqual(len(data["disks"]), 3)
        self.assertTrue(any(d["in_use"] == "system disk" for d in data["disks"]))
    def test_system_disk_protected(self):
        r = app.disk_action({"action": "wipe", "disk": "sda", "confirm": "sda"})
        self.assertFalse(r["ok"]); self.assertIn("system disk", r["error"])
    def test_wipe_needs_typed_confirm(self):
        r = app.disk_action({"action": "wipe", "disk": "sdd", "confirm": "yes"})
        self.assertFalse(r["ok"])
    def test_zfs_snapshot_validation(self):
        r = app.zfs_action({"action": "snapshot-rollback", "snapshot": "tank@x;id", "confirm": "x"})
        self.assertFalse(r["ok"])
    def test_btrfs_path_traversal_blocked(self):
        r = app.btrfs_action({"action": "subvolume-create", "pool": "photos", "path": "../etc"})
        self.assertFalse(r["ok"])
    def test_help_topics(self):
        self.assertGreaterEqual(len(app.HELP_TOPICS), 6)
    def test_password_hash(self):
        rec = app.hash_pw("secret123")
        self.assertTrue(app.check_pw("secret123", rec))
        self.assertFalse(app.check_pw("wrong", rec))

class SetupWizardTests(unittest.TestCase):
    def test_setup_state(self):
        self.assertEqual(app.setup_state({"pools":[]}),
                         {"needs_setup":True,"fresh":True})
        st=app.setup_state({"pools":[{"name":"tank"}]})
        self.assertTrue(st["needs_setup"]); self.assertFalse(st["fresh"])
        st=app.setup_state({"pools":[],"setup_done":True})
        self.assertFalse(st["needs_setup"])
    def test_create_own_admin(self):
        import tempfile
        with tempfile.TemporaryDirectory() as td:
            orig=(app.CONFIG_PATH,app.AUDIT_PATH,app.DEMO)
            app.CONFIG_PATH=pathlib.Path(td)/"config.json"
            app.AUDIT_PATH=pathlib.Path(td)/"audit.log"; app.DEMO=False
            try:
                self.assertFalse(app.create_own_admin("rasel","short","short")["ok"])
                r=app.create_own_admin("rasel","longpassword","longpassword")
                self.assertTrue(r["ok"])
                self.assertEqual(app.authenticate("rasel","longpassword"),
                                 ("admin","portal"))
                self.assertEqual(app.authenticate("rasel","wrongpassword"),(None,None))
                self.assertFalse(app.setup_state()["needs_setup"])
            finally:
                app.CONFIG_PATH,app.AUDIT_PATH,app.DEMO=orig
    def test_wizard_pages(self):
        src=pathlib.Path(app.__file__).read_text()
        for tok in ("/setup","setup wizard","Create my KirraDisk admin account",
                    "Use my Linux account"):
            self.assertIn(tok,src)

if __name__ == "__main__":
    unittest.main()
