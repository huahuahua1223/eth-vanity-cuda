#!/usr/bin/env python3
"""Phase 2 acceptance. No cloud APIs, credentials, wallet inputs or external targets."""
import argparse
import os
from pathlib import Path
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from time import monotonic

sys.dont_write_bytecode = True
import bundle
import monitor
from report import CheckError, Report, require

ROOT = bundle.ROOT
HERE = Path(__file__).resolve().parent
SOURCE = HERE / "device_check.cu"


def execute(argv, *, timeout=45, expected=0, env=None):
    """Return output for allowlisted checks only. Never log raw subprocess output."""
    try:
        proc = subprocess.run(argv, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise CheckError("子进程超时") from None
    except OSError:
        raise CheckError("本地工具无法启动，请核对依赖") from None
    require(proc.returncode == expected, f"子进程返回 {proc.returncode}，预期 {expected}")
    return proc.stdout.decode("utf-8", errors="replace")


def local_host(sanitize):
    env = dict(os.environ, SANITIZE=str(int(sanitize)), npm_config_offline="true")
    text = execute(["bash", "tests/run-host.sh"], timeout=240, env=env)
    for marker in ("host checks passed", "result file checks passed", "run state checks passed",
                   "C++ writer to Node verifier passed", "run classification checks passed",
                   "Run labels and independent mismatch rejection passed"):
        require(marker in text, "主机测试缺少完成标记")
    counts = {key: int(v) for key, v in re.findall(r"^# (tests|pass|fail|skipped) (\d+)$", text, re.M)}
    require(counts.get("tests", 0) >= 28 and counts.get("pass") == counts["tests"]
            and counts.get("fail") == counts.get("skipped") == 0, "Node.js 用例未全部通过")
    return f"4 组 C++，Node.js {counts['pass']}/{counts['tests']}，C++ 写入与离线 CLI 联测通过"


def check_tests():
    text = execute([sys.executable, "-B", "-m", "unittest", "discover", "-s", str(HERE),
                    "-p", "test_*.py"], timeout=60)
    match = re.search(r"Ran (\d+) tests?", text)
    require(match and int(match[1]) > 0 and text.rstrip().endswith("OK"), "单元测试未完整执行")
    return f"{match[1]} 项测试通过，含模拟设备采样和失败路径"


def check_host_build(binary):
    execute([os.environ.get("CXX", "c++"), "-x", "c++", "-std=c++17", "-O2",
             "-DDEVICE_CHECK_HOST", str(SOURCE), "-o", str(binary)])
    require(execute([binary]).strip() == "DEVICE_CHECK_HOST_OK", "固定样例主机参考失败")
    for bad in ("0", "-1", "1201", "x"):
        execute([binary, "--soak-seconds", bad], expected=2)
    return "EOA、CREATE、CREATE2、CREATE3、公开曲线点取负、双端连续分类、10 连满额与匹配正反例；时限参数边界已拒绝"


def preflight(folder):
    require(sys.platform == "linux", "实机入口仅支持 Linux")
    require(shutil.which("nvcc") and shutil.which("nvidia-smi"), "缺少 NVCC 或 nvidia-smi")
    version = re.search(r"release (\d+\.\d+),", execute(["nvcc", "--version"]))
    require(version and version[1] == "12.8", "验收基线要求 CUDA 12.8 devel")
    probe = monitor.collect(folder / "probe.csv", 4, 4, threading.Event())
    validate_device(probe)
    return f"{probe['gpu_name']}，驱动 {probe['driver']}，CUDA {version[1]}，单卡可见"


def validate_device(summary):
    require(summary["ok"] and summary["errors"] == 0, "无法取得单张 RTX 4090 的有效监控数据")
    memory = summary["metrics"]["memory_total_mib"]
    require(23500 <= memory["min"] <= memory["max"] <= 25000, "设备显存不符合 24 GB 规格")


def compile_gpu(folder):
    flags = ["nvcc", "-std=c++17", "-O3", "-arch=sm_89", "-Xcompiler=-pthread"]
    main = folder / "production"
    execute(flags + ["src/main.cu", "-o", main], timeout=240)
    require("--runs" in execute([main, "--help"]), "生产入口缺少连续分类开关")
    # An existing output must be rejected before a worker is created.
    init = folder / "fixture.hex"
    init.write_text("6000", encoding="ascii")
    guard = folder / "never-overwrite"
    guard.write_bytes(b"unchanged")
    text = execute([main, "--contract2", "--device", "0", "--address", "1"*40, "--bytecode", init,
                    "--prefix", "a", "--output", guard, "--max-seconds", "1"], expected=1)
    require("Cannot create a new result file" in text and guard.read_bytes() == b"unchanged",
            "生产程序未按预期拒绝已有文件")
    # Public generator point only. The existing path prevents any search.
    generator = ("0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                 "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8")
    text = execute([main, "--runs", "--contract", "--public-key", generator,
                    "--full-tens", "ffffff", "--device", "0", "--output", guard,
                    "--max-seconds", "1"], expected=1)
    require("Cannot create a new result file" in text and guard.read_bytes() == b"unchanged",
            "连续分类入口未按预期拒绝已有文件")
    execute(flags + [SOURCE, "-o", folder / "device"], timeout=180)
    return "sm_89 生产程序和验收程序编译完成，生产入口已初始化设备并拒绝覆盖原文件"


def check_device(binary):
    require(execute([binary]).strip() == "DEVICE_CHECK_OK", "GPU 已知答案错误")
    return "GPU 固定向量及双端分类已逐项比对，未输入钱包数据"

def supervise(proc, duration, interrupt, telemetry):
    """Require increasing progress and an explicit completion marker."""
    started = last = monotonic()
    marks, buffer, final = [], b"", None
    with selectors.DefaultSelector() as poller:
        poller.register(proc.stdout, selectors.EVENT_READ)
        while True:
            now = monotonic()
            require(now - started < duration + 35, "超出外部运行时限")
            require(now - last < 30, "固定样例连续 30 秒无心跳")
            if telemetry and not telemetry.get("ok"):
                raise CheckError("监控采样中断")
            if not poller.select(0.5):
                continue
            block = os.read(proc.stdout.fileno(), 4096)
            if not block:
                break
            buffer += block
            require(len(buffer) < 8192, "异常输出过长")
            while b"\n" in buffer:
                line, buffer = buffer.split(b"\n", 1)
                require(final is None, "终止标记后仍有输出")
                match = re.fullmatch(rb"DEVICE_CHECK_PROGRESS batches=(\d{1,20})", line)
                if match:
                    batch = int(match[1])
                    require(batch > (marks[-1] if marks else 0), "批次没有进展")
                    marks.append(batch)
                    last = monotonic()
                    if interrupt and len(marks) == 1:
                        proc.send_signal(signal.SIGTERM)
                else:
                    final = line
    code = proc.wait(timeout=5)
    require(marks and not buffer, "缺少进度或输出截断")
    if interrupt:
        require(code == 130 and final == b"DEVICE_CHECK_INTERRUPTED", "未按预期处理中断")
    else:
        require(code == 0 and monotonic() - started >= duration and len(marks) >= max(1, duration // 10 - 1),
                "稳定性检查提前退出或进度缺失")
    return final, len(marks)


def exercise(binary, seconds, *, device=False, interrupt=False, report=None):
    stop = threading.Event()
    readings = {}
    watcher = None
    proc = subprocess.Popen([binary, "--soak-seconds", str(seconds)], cwd=ROOT,
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        if device and not interrupt:
            def sample():
                try:
                    readings.update(monitor.collect(report.out / "telemetry.csv", seconds + 35, 2, stop, proc.pid))
                except Exception:
                    readings.update(ok=False, errors=1, samples=0, gpu_name=None, driver=None)
            watcher = threading.Thread(target=sample, daemon=True)
            watcher.start()
        final, count = supervise(proc, seconds, interrupt, readings)
    finally:
        stop.set()
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        proc.stdout.close()
        if watcher:
            watcher.join(timeout=6)
            if readings:
                report.data["telemetry"] = dict(readings)
    if interrupt:
        return "收到首个有效进度后发送 SIGTERM，已确认中断标记及退出码 130"
    require(final == (b"DEVICE_CHECK_OK" if device else b"DEVICE_CHECK_HOST_OK"),
            "运行环境与成功标记不一致")
    if device:
        require(readings and not watcher.is_alive(), "监控线程未完成")
        validate_device(readings)
        require(readings["samples"] >= seconds * 0.45, "有效采样少于预期的 90%")
    return f"固定向量重复验证 {seconds} 秒，共 {count} 次有效心跳"

def local(report, temp):
    report.check("生产源码校验", lambda: f"{len(bundle.inputs()) - 1} 个白名单文件，{len(bundle.SOURCES)} 个生产文件摘要匹配")
    report.check("本地回归", lambda: local_host(False))
    report.check("ASan 与 UBSan", lambda: local_host(True))
    report.check("监控与验收逻辑", check_tests)
    host = temp / "host"
    report.check("固定向量主机参考", lambda: check_host_build(host))
    report.check("主机计时与心跳", lambda: exercise(host, 12))
    report.check("主机中断演练", lambda: exercise(host, 30, interrupt=True))

    def package():
        digest = bundle.pack(report.out / "phase2.tar")
        shutil.copyfile(HERE / "ACCEPTANCE.md", report.out / "ACCEPTANCE.md")
        report.data["bundle_sha256"] = digest
        (report.out / "phase2.tar.sha256").write_text(digest + "  phase2.tar\n", encoding="ascii")
        return "phase2.tar 已逐文件回读，未包含仓库历史、钱包或本地结果"
    report.check("离线交付包", package)


def gpu(report, temp, seconds):
    report.check("交付包完整性", bundle.verify)
    report.check("实机环境", lambda: preflight(temp))
    report.check("编译与防覆盖", lambda: compile_gpu(temp))
    binary = temp / "device"
    report.check("单卡已知答案", lambda: check_device(binary))
    report.check("单卡中断演练", lambda: exercise(binary, 60, device=True, interrupt=True))
    report.check("单卡稳定性与监控", lambda: exercise(binary, seconds, device=True, report=report))


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=["local", "gpu"])
    parser.add_argument("--out", type=Path, required=True, help="fresh directory outside the kit")
    parser.add_argument("--seconds", type=int, choices=(900, 1200), default=900, help="GPU soak duration")
    args = parser.parse_args()
    os.umask(0o077)
    output = args.out.resolve()
    if output == ROOT or ROOT in output.parents:
        parser.error("use a new output directory outside this repository")
    try:
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
    except OSError:
        parser.error("cannot create a fresh output directory")
    report = Report(output, args.mode)
    try:
        with tempfile.TemporaryDirectory(prefix="phase2-") as tmp:
            if args.mode == "local":
                local(report, Path(tmp))
            else:
                gpu(report, Path(tmp), args.seconds)
        report.finish()
    except (Exception, KeyboardInterrupt):
        print("验收未完成，请看输出目录中的 report.md。", file=sys.stderr)
        return 1
    print(report.data["verdict"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
