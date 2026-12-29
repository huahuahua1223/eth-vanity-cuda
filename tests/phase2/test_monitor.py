"""Synthetic monitor tests. All nvidia-smi calls are replaced even on GPU hosts."""

import contextlib
import csv
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

if __package__:
    from . import monitor
else:
    import monitor


ROW = b"NVIDIA GeForce RTX 4090, 570.86.15, 90, 2048, 24564, 62, 315.5, 2670, 10501\n"


def response(data=ROW, code=0):
    return subprocess.CompletedProcess([], code, data, b"private diagnostic")


class MonitorTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.output = Path(tmp.name) / "test.csv"
        subprocess_mock = mock.patch.object(monitor.subprocess, "run", return_value=response())
        self.query = subprocess_mock.start()
        self.addCleanup(subprocess_mock.stop)
        self.stop = threading.Event()
        self.clock = 0.0
        clock_mock = mock.patch.object(monitor, "time")
        clock_mock.start().monotonic.side_effect = lambda: self.clock
        self.addCleanup(clock_mock.stop)
        self.stop.wait = self.advance

    def advance(self, delay):
        self.clock += delay
        return self.stop.is_set()

    def rows(self):
        with self.output.open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))

    def test_csv_and_summary(self):
        self.query.side_effect = [response(), response(ROW.replace(b", 90,", b", 80,"))]
        report = monitor.collect(self.output, 2, 1, self.stop)
        self.assertTrue(report["ok"])
        self.assertEqual((report["samples"], report["errors"]), (2, 0))
        self.assertEqual(report["gpu_name"], "NVIDIA GeForce RTX 4090")
        self.assertEqual(report["driver"], "570.86.15")
        self.assertEqual(report["metrics"]["gpu_util_pct"],
                         dict(count=2, min=80, max=90, mean=85))
        self.assertNotIn("cpu_pct", report["metrics"])
        json.dumps(report, allow_nan=False)
        rows = self.rows()
        self.assertEqual(len(rows), 2)
        self.assertEqual(float(rows[1]["elapsed_s"]), 1.0)
        self.assertTrue(rows[0]["timestamp_utc"].endswith("+00:00"))
        self.assertEqual(rows[0]["cpu_pct"], "")
        self.assertEqual([float(rows[0][key]) for key in monitor._GPU],
                         [90, 2048, 24564, 62, 315.5, 2670, 10501])
        if os.name == "posix":
            self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        for call, timeout in zip(self.query.call_args_list, (2, 1)):
            self.assertEqual(call.args[0][0], "nvidia-smi")
            self.assertEqual(call.kwargs["timeout"], timeout)
            self.assertEqual(call.kwargs["stderr"], subprocess.DEVNULL)
            self.assertFalse(call.kwargs.get("shell", False))

    def test_bad_or_failed_gpu_query_never_exposes_raw_values(self):
        cases = [
            (FileNotFoundError("private path"), "query_unavailable"),
            (subprocess.TimeoutExpired("private command", 1), "query_timeout"),
            (response(b"private stdout", 1), "query_failed"),
            (response(b""), "expected_one_gpu"),
            (response(ROW + ROW), "expected_one_gpu"),
            (response(ROW.replace(b"4090", b"4090 D")), "gpu_mismatch"),
            (response(ROW.replace(b"4090", b"4090 Laptop GPU")), "gpu_mismatch"),
            (response(ROW.replace(b"570.86.15", b"private")), "invalid_driver"),
            (response(ROW.replace(b"315.5", b"[N/A]")), "invalid_response"),
            (response(ROW.replace(b"315.5", b"NaN")), "invalid_metrics"),
            (response(ROW.replace(b"2048", b"25555")), "invalid_metrics"),
            (response(ROW.replace(b", 90,", b", 101,")), "invalid_metrics"),
            (response(b"\xffprivate"), "invalid_response"),
            (response(b"x" * 4097), "invalid_response"),
        ]
        for index, (failure, reason) in enumerate(cases):
            with self.subTest(case=index):
                self.query.side_effect = [failure]
                out = self.output.with_name(f"failure-{index}.csv")
                result = monitor.collect(out, 20, 1, self.stop)
                self.assertFalse(result["ok"])
                self.assertEqual((result["error"], result["errors"], result["samples"]),
                                 (reason, 1, 0))
                self.assertNotIn("private", json.dumps(result, allow_nan=False))
                self.assertEqual(len(out.read_text().splitlines()), 1)
                self.assertLessEqual(self.query.call_args.kwargs["timeout"], 3)

    def test_late_failure_preserves_previous_sample_but_fails_run(self):
        self.query.side_effect = [response(), response(ROW.replace(b"570.86", b"570.87"))]
        report = monitor.collect(self.output, 5, 1, self.stop)
        self.assertEqual((report["ok"], report["error"]), (False, "gpu_changed"))
        self.assertEqual(report["samples"], 1)
        self.assertEqual(len(self.rows()), 1)

    def test_process_samples_and_recycled_pid(self):
        data = [(111, 1, 32), (111, 2.5, 64), None, (222, 10, 256)]
        with mock.patch.object(monitor, "_process", side_effect=data):
            report = monitor.collect(self.output, 4, 1, self.stop, pid=123)
        self.assertTrue(report["ok"])
        self.assertEqual(report["process_misses"], 2)
        self.assertEqual(report["metrics"]["rss_mib"]["max"], 64)
        self.assertEqual([row["cpu_pct"] for row in self.rows()], ["", "150.0", "", ""])

    def test_linux_proc_fields(self):
        fields = ["S"] + ["0"] * 21
        fields[11], fields[12], fields[19], fields[21] = "150", "50", "111", "512"
        stat = ("123 (worker ) name) " + " ".join(fields)).encode()
        with mock.patch.object(monitor.sys, "platform", "linux"), \
                mock.patch("builtins.open", mock.mock_open(read_data=stat)) as read, \
                mock.patch.object(monitor.os, "sysconf", create=True,
                                  side_effect={"SC_CLK_TCK": 100, "SC_PAGE_SIZE": 4096}.get):
            self.assertEqual(monitor._process(123), (111, 2, 2))
            read.assert_called_once_with("/proc/123/stat", "rb")

    def test_stop_does_not_start_another_query(self):
        def finish(*args, **kwargs):
            self.stop.set()
            return response()
        self.query.side_effect = finish
        report = monitor.collect(self.output, 10, 1, self.stop)
        self.assertTrue(report["ok"])
        self.assertEqual(report["samples"], 1)
        second = monitor.collect(self.output.with_name("empty.csv"), 10, 1, self.stop)
        self.assertEqual(second["error"], "no_samples")
        self.query.assert_called_once()

    def test_invalid_input_and_existing_file(self):
        for duration, interval, pid in ((0, 1, None), (1, -1, None), (float("inf"), 1, None),
                                        (1, float("nan"), None), (1, 1, 0)):
            result = monitor.collect(self.output, duration, interval, self.stop, pid)
            self.assertEqual(result["error"], "invalid_arguments")
        self.assertFalse(self.output.exists())
        self.output.write_text("existing")
        self.assertEqual(monitor.collect(self.output, 2, 1, self.stop)["error"], "output_exists")
        self.assertEqual(self.output.read_text(), "existing")
        self.query.assert_not_called()

    def test_cli_failure_json_and_exit_status(self):
        self.query.return_value = response(b"private diagnostics", 1)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            status = monitor.main(["--output", str(self.output), "--duration", "1"])
        self.assertEqual(status, 1)
        self.assertEqual(json.loads(out.getvalue())["error"], "query_failed")
        self.assertNotIn("private", out.getvalue())


if __name__ == "__main__":
    unittest.main()
