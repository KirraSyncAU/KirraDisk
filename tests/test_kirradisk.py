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


class Phase1Tests(unittest.TestCase):
    def test_smart_verdict_good_caution_bad(self):
        good=app.smart_parse({"smart_status":{"passed":True},"ata_smart_attributes":{"table":[
            {"id":5,"name":"Reallocated","value":100,"worst":100,"thresh":5,"raw":{"value":0}}]}})
        self.assertEqual(good["verdict"],"Good")
        caution=app.health_report("sdd")
        self.assertEqual(caution["verdict"],"Caution")
        self.assertTrue(any("pending" in r.lower() for r in caution["reasons"]))
        bad=app.smart_parse({"smart_status":{"passed":False}})
        self.assertEqual(bad["verdict"],"Bad")
        self.assertEqual(app.smart_parse({})["verdict"],"Unknown")
    def test_nvme_health(self):
        r=app.health_report("sda")
        self.assertEqual(r["verdict"],"Good"); self.assertEqual(r["nvme"]["percentage_used"],12)
        self.assertTrue(r["history"])
    def test_image_plan_validation(self):
        plan,err=app.image_plan({"source":"sdd","dest":"/srv/tank/sdd.img","mode":"rescue","compression":"zstd"})
        self.assertIsNone(err); self.assertTrue(plan["dest"].endswith(".zst"))
        for bad in ({"source":"sdd;id","dest":"/srv/x.img"},
                    {"source":"sdd","dest":"/etc/x.img"},
                    {"source":"sdd","dest":"/srv/../etc/x.img"},
                    {"source":"sdd","dest":"/srv/x.txt"}):
            self.assertIsNotNone(app.image_plan(bad)[1])
    def test_restore_clone_safety(self):
        r=app.restore_action({"image":"/srv/tank/x.img","disk":"sda","confirm":"ERASE /dev/sda"})
        self.assertFalse(r["ok"]); self.assertIn("system disk",r["error"])
        r=app.clone_action({"source":"sdd","disk":"sdd","confirm":"ERASE /dev/sdd"})
        self.assertFalse(r["ok"])
        r=app.restore_action({"image":"/srv/tank/x.img","disk":"sdd","confirm":"yes"})
        self.assertFalse(r["ok"]); self.assertIn("ERASE",r["error"])
    def test_demo_jobs_and_catalogue(self):
        r=app.imaging_action({"action":"scan","disk":"sdd"})
        self.assertTrue(r["ok"])
        jobs=app.jobs_list()["jobs"]
        self.assertTrue(jobs and jobs[0]["buckets"])
        self.assertTrue(app.image_catalogue()["images"])
        self.assertTrue(app.image_partitions("/srv/tank/x.img")["partitions"])
        r=app.capture_action({"source":"sdd","dest":"/srv/tank/sdd.img","mode":"raw","compression":"none"})
        self.assertTrue(r["ok"])
    def test_extract_traversal_blocked(self):
        self.assertFalse(app.extract_action({"image":"/srv/x.img","path":"../etc/passwd","dest":"/mnt/out"})["ok"])

if __name__ == "__main__":
    unittest.main()

class TestHelpAbout(unittest.TestCase):
    def test_help_about_standard(self):
        html = app.APP_HTML
        for needle in ("Help → About", "⭐ About KirraDisk", "Copy system info",
                       "Rasel Mahmud", "Ashi and Arizrah", "KirraSyncAU@gmail.com",
                       "github.com/KirraSyncAU/KirraDisk/releases",
                       "github.com/KirraSyncAU/KirraDisk/issues", "verChip", "footVer"):
            self.assertIn(needle, html)
        self.assertNotIn("['about'", html)  # no separate About tab
