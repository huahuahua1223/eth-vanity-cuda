"""Exercise orchestration locally. No GPU access, network requests, or user data."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import bundle
from report import CheckError, Report
import run


class Acceptance(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)

    def test_check_bundle_roundtrip(self):
        files = bundle.inputs()
        self.assertEqual(len(bundle.SOURCES), 20)
        for name, data in files.items():
            dest = self.folder / name
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(data)
        bundle.verify(self.folder)
        original = self.folder / "src/main.cu"
        original.write_bytes(b"tampered")
        with self.assertRaises(CheckError):
            bundle.verify(self.folder)
        original.unlink()
        with self.assertRaises(CheckError):
            bundle.verify(self.folder)
        original.symlink_to("keccak.h")
        with self.assertRaises(CheckError):
            bundle.verify(self.folder)

    def test_deterministic_pack_no_overwrite(self):
        target = self.folder / "first.tar"
        self.assertEqual(bundle.pack(target), bundle.pack(self.folder / "second.tar"))
        with self.assertRaises(FileExistsError):
            bundle.pack(target)

    def test_existing_directory_rejected(self):
        proc = subprocess.run([sys.executable, "-B", str(run.HERE / "run.py"), "local",
                               "--out", str(self.folder)], capture_output=True)
        self.assertEqual(proc.returncode, 2)
        self.assertFalse(list(self.folder.iterdir()))

    def test_no_false_pass_or_sensitive_error(self):
        report = Report(self.folder, "local")
        with self.assertRaises(RuntimeError):
            report.check("模拟失效", mock.Mock(side_effect=RuntimeError("not-for-logs")))
        evidence = (self.folder / "report.json").read_text()
        self.assertNotIn("not-for-logs", evidence)
        self.assertEqual(json.loads(evidence)["checks"][0]["status"], "失败")
        self.assertIn("未通过", (self.folder / "report.md").read_text())

    def test_gpu_preflight_fails_without_device(self):
        with mock.patch.object(run.sys, "platform", "linux"), \
             mock.patch.object(run.shutil, "which", return_value=None), \
             mock.patch.object(run, "execute") as execute:
            with self.assertRaises(CheckError):
                run.preflight(self.folder)
            execute.assert_not_called()

    def test_wrong_memory_or_monitor_failure(self):
        sample = {"ok": True, "errors": 0, "metrics": {"memory_total_mib": {"min": 12000, "max": 12000}}}
        with self.assertRaises(CheckError):
            run.validate_device(sample)
        with self.assertRaises(CheckError):
            run.validate_device({"ok": False})

    def test_gpu_preflight_probes_both_modes_with_an_existing_guard(self):
        def synthetic(argv, **options):
            if argv[0] == "nvcc":
                self.assertIn("-arch=sm_89", argv)
                return ""
            if "--help" in argv:
                return "--runs"
            self.assertEqual(options["expected"], 1)
            self.assertEqual(Path(argv[argv.index("--output")+1]).read_bytes(), b"unchanged")
            return "Cannot create a new result file"
        with mock.patch.object(run, "execute", side_effect=synthetic) as invoked:
            run.compile_gpu(self.folder)
        args = [c.args[0] for c in invoked.call_args_list if "--output" in c.args[0]]
        self.assertEqual(len(args), 2)
        self.assertIn("--contract2", args[0])
        self.assertIn("--runs", args[1])
        self.assertIn("--public-key", args[1])
        self.assertNotIn("--allow-plaintext-private-key", args[1])

    def control(self, message, code=0, seconds=0):
        with subprocess.Popen([sys.executable, "-c", "import sys;print(sys.argv[1]);sys.exit(int(sys.argv[2]))",
                               message, str(code)], stdout=subprocess.PIPE) as child:
            return run.supervise(child, seconds, False, {})

    def test_truncated_stalled_early_and_wrong_exit(self):
        prefix = "DEVICE_CHECK_PROGRESS batches=1\n"
        for msg, code, duration in [("", 0, 0), (prefix * 2 + "DEVICE_CHECK_OK", 0, 0),
                                    (prefix + "DEVICE_CHECK_OK", 1, 0),
                                    (prefix + "DEVICE_CHECK_OK", 0, 900),
                                    (prefix + "DEVICE_CHECK_OK\nunexpected", 0, 0)]:
            with self.subTest(code=code, seconds=duration), self.assertRaises(CheckError):
                self.control(msg, code, duration)

    def test_host_marker_cannot_pass_as_device(self):
        with mock.patch.object(run, "execute", return_value="DEVICE_CHECK_HOST_OK\n"):
            with self.assertRaises(CheckError):
                run.check_device("mock")

    def test_public_heartbeat_and_terminal_status(self):
        text = "DEVICE_CHECK_PROGRESS batches=1\nDEVICE_CHECK_PROGRESS batches=2\nDEVICE_CHECK_HOST_OK"
        self.assertEqual(self.control(text), (b"DEVICE_CHECK_HOST_OK", 2))

    def test_monitor_and_supervisor_integration(self):
        # Simulate both ends in a throwaway directory. No hardware verdict is published.
        proc = self.folder / "synthetic"
        proc.write_text(f"#!{sys.executable}\nimport time\n"
                        "print('DEVICE_CHECK_PROGRESS batches=1',flush=True)\n"
                        "time.sleep(1.05)\nprint('DEVICE_CHECK_OK')\n")
        proc.chmod(0o700)
        report = Report(self.folder, "gpu")
        row = (10, 1500, 24564, 55, 100, 1500, 9000)
        with mock.patch.object(run.monitor, "_query", return_value=("RTX 4090", "555.55", row)):
            run.exercise(proc, 1, device=True, report=report)
        self.assertTrue((self.folder / "telemetry.csv").exists())
        self.assertTrue(report.data["telemetry"]["ok"])
        report.write()
        self.assertIn("GPU 温度", (self.folder / "report.md").read_text())
        self.assertIn("尚未验收", (self.folder / "report.md").read_text())

    def test_monitor_failure_stops_workload(self):
        proc = self.folder / "synthetic"
        proc.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(20)\n")
        proc.chmod(0o700)
        report = Report(self.folder, "gpu")
        with mock.patch.object(run.monitor, "_query",
                               side_effect=run.monitor._Failure("query_timeout")):
            with self.assertRaisesRegex(CheckError, "监控采样中断"):
                run.exercise(proc, 2, device=True, report=report)
        self.assertEqual(report.data["telemetry"]["errors"], 1)

    def test_cpu_and_gpu_modes_cannot_share_a_report(self):
        report = Report(self.folder, "local")
        with self.assertRaises(CheckError):
            report.finish()
        report.check("模拟步骤", lambda: "仅限临时目录")
        report.finish()
        self.assertIn("未进行 GPU 实测", (self.folder / "report.md").read_text())
        self.assertNotIn("telemetry", report.data)


if __name__ == "__main__":
    unittest.main()
