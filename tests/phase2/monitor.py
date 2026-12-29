#!/usr/bin/env python3
"""Read-only telemetry for exactly one visible RTX 4090. Python 3.9+, stdlib only."""

import argparse
import csv
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time


# No process listing, serials, UUIDs, environment dump or user-supplied query.
_COMMAND = (
    "nvidia-smi",
    "--query-gpu=name,driver_version,utilization.gpu,memory.used,memory.total,"
    "temperature.gpu,power.draw,clocks.current.sm,clocks.current.memory",
    "--format=csv,noheader,nounits",
)
_GPU = ("gpu_util_pct", "memory_used_mib", "memory_total_mib", "temperature_c",
        "power_w", "sm_clock_mhz", "memory_clock_mhz")
_METRICS = _GPU + ("cpu_pct", "rss_mib")
_HEADER = ("timestamp_utc", "elapsed_s", "gpu_name", "driver") + _METRICS
_QUERY_TIMEOUT = 3.0


class _Failure(Exception):
    """Only fixed, non-sensitive reason codes may reach a report."""


def _query(timeout):
    try:
        proc = subprocess.run(_COMMAND, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=False, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise _Failure("query_timeout") from None
    except OSError:
        raise _Failure("query_unavailable") from None
    if proc.returncode:
        raise _Failure("query_failed")
    if len(proc.stdout) > 4096:
        raise _Failure("invalid_response")
    try:
        lines = proc.stdout.decode("ascii").splitlines()
        if len(lines) != 1:
            raise _Failure("expected_one_gpu")
        fields = [s.strip() for s in next(csv.reader(lines, strict=True))]
        if len(fields) != 2 + len(_GPU):
            raise _Failure("invalid_response")
        name, driver = fields[:2]
        if not re.fullmatch(r"(?:NVIDIA )?(?:GeForce )?RTX 4090", name):
            raise _Failure("gpu_mismatch")
        if not re.fullmatch(r"\d{1,4}(?:\.\d{1,4}){1,3}", driver):
            raise _Failure("invalid_driver")
        values = tuple(float(s) for s in fields[2:])
    except (ValueError, csv.Error, StopIteration):
        raise _Failure("invalid_response") from None
    if (not all(0 <= v <= 1e7 for v in values) or values[0] > 100 or
            values[2] <= 0 or values[1] > values[2] or values[3] > 150):
        raise _Failure("invalid_metrics")
    return name, driver, values


def _process(pid):
    """Return process start ticks, cumulative CPU seconds and RSS, if available."""
    if sys.platform != "linux":
        return None
    try:
        with open(f"/proc/{pid}/stat", "rb") as stream:
            # comm can contain spaces and parentheses. Field 3 follows the final ')'.
            fields = stream.read(4096).rsplit(b")", 1)[1].split()
        ticks = int(fields[11]) + int(fields[12])
        return (int(fields[19]), ticks / os.sysconf("SC_CLK_TCK"),
                int(fields[21]) * os.sysconf("SC_PAGE_SIZE") / 1048576)
    except (OSError, IndexError, ValueError, OverflowError):
        return None


def _private_file(path, flags):
    return os.open(path, flags | getattr(os, "O_NOFOLLOW", 0), 0o600)


def collect(output: Path, duration: float, interval: float, stop: threading.Event,
            pid: int = None) -> dict:
    """Sample synchronously until stopped or the time budget ends.

    A failed GPU query ends the run with ok=False, even after valid samples.
    Optional process data can be absent after exit. CPU uses 100% per core.
    """
    summary = dict(ok=False, samples=0, gpu_name=None, driver=None, errors=0,
                   error=None, process_misses=0, metrics={})
    stats = summary["metrics"]
    start = time.monotonic()
    previous = None
    try:
        if (not all(isinstance(n, (int, float)) and not isinstance(n, bool) and
                    math.isfinite(n) and 0 < n <= threading.TIMEOUT_MAX
                    for n in (duration, interval)) or
                (pid is not None and (type(pid) is not int or not 0 < pid < 2**31))):
            raise _Failure("invalid_arguments")
        deadline = start + duration
        with open(output, "x", encoding="utf-8", newline="", opener=_private_file) as stream:
            writer = csv.writer(stream, lineterminator="\n")
            writer.writerow(_HEADER)
            while not stop.is_set():
                before = time.monotonic()
                if before >= deadline:
                    break
                name, driver, gpu = _query(min(_QUERY_TIMEOUT, deadline - before))
                if summary["samples"] and (name, driver) != (summary["gpu_name"], summary["driver"]):
                    raise _Failure("gpu_changed")
                now = time.monotonic()
                stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
                cpu = rss = None
                if pid is not None:
                    proc = _process(pid)
                    if proc is None or (previous and proc[0] != previous[0]):
                        summary["process_misses"] += 1
                    else:
                        if previous and now > previous[2] and proc[1] >= previous[1]:
                            cpu = round(100 * (proc[1] - previous[1]) / (now - previous[2]), 3)
                        previous = (proc[0], proc[1], now)
                        rss = proc[2]
                values = gpu + (cpu, rss)
                writer.writerow((stamp, round(now - start, 6), name, driver) + values)
                stream.flush()
                summary.update(samples=summary["samples"] + 1, gpu_name=name, driver=driver)
                for key, value in zip(_METRICS, values):
                    if value is None:
                        continue
                    s = stats.setdefault(key, dict(count=0, min=value, max=value, mean=0.0))
                    s["count"] += 1
                    s["min"] = min(s["min"], value)
                    s["max"] = max(s["max"], value)
                    s["mean"] += (value - s["mean"]) / s["count"]
                # No catch-up bursts when the subprocess took longer than the interval.
                delay = min(before + interval, deadline) - time.monotonic()
                if delay > 0 and stop.wait(delay):
                    break
        if not summary["samples"]:
            raise _Failure("no_samples")
        summary["ok"] = True
    except _Failure as failure:
        summary.update(errors=1, error=str(failure))
    except FileExistsError:
        summary.update(errors=1, error="output_exists")
    except (OSError, ValueError, OverflowError):
        summary.update(errors=1, error="output_failed")
    for item in stats.values():
        item["mean"] = round(item["mean"], 3)
    summary["elapsed_s"] = round(time.monotonic() - start, 6)
    return summary


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid monitor arguments. See --help.\n")


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output", type=Path, required=True, help="new CSV path")
    parser.add_argument("--duration", type=float, required=True, help="maximum seconds")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between samples")
    parser.add_argument("--pid", type=int, help="optional Linux process for CPU and RSS")
    args = parser.parse_args(argv)
    result = collect(args.output, args.duration, args.interval, threading.Event(), args.pid)
    print(json.dumps(result, allow_nan=False, separators=(",", ":")))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
