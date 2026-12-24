import sys, unittest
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

if __name__ == "__main__":
    unittest.main()
