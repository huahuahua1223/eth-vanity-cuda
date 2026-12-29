"""Write evidence incrementally. Never copy raw tool output or environment variables."""
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic

BASE = "58444b05489654f1ace00335bf5194ba254e1a76"


class CheckError(Exception):
    """Messages must be fixed public text or validated numeric counters."""


def require(ok, message):
    if not ok:
        raise CheckError(message)


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def save(path: Path, text):
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def render(data):
    local = data["mode"] == "local"
    lines = [
        "# RTX 4090 单卡验收记录" if not local else "# RTX 4090 单卡验收 · 本地准备记录",
        "", "**" + data["verdict"] + "**", "",
        f"- 生产源码基线 `{BASE}`",
        "- 开始时间 " + data["started"] + "（UTC）",
        "- 累计用时 %.1f 秒" % data["elapsed_seconds"],
    ]
    if local:
        lines.append("- 本地模式未创建云资源，未产生 GPU 租赁费用。模拟数据不计入实机结果。")
    if data.get("bundle_sha256"):
        lines.append(f"- 交付包 SHA-256 `{data['bundle_sha256']}`")
    lines.extend(["", "## 核验明细", "", "| 项目 | 状态 | 秒 | 依据 |",
                  "| --- | --- | ---: | --- |"])
    for row in data["checks"]:
        lines.append("| {title} | {status} | {seconds:.1f} | {detail} |".format(**row))
    if data.get("telemetry"):
        telemetry = data["telemetry"]
        lines.extend(["", "## 单卡监控", "",
                      "型号 {gpu_name}，驱动 {driver}，有效采样 {samples}，错误 {errors}。".format(**telemetry),
                      "", "详见同目录的 telemetry.csv 与 report.json。", ""])
        labels = {"gpu_util_pct": "GPU 利用率 (%)", "memory_used_mib": "已用显存 (MiB)",
                  "memory_total_mib": "总显存 (MiB)", "temperature_c": "GPU 温度 (°C)",
                  "power_w": "功耗 (W)", "sm_clock_mhz": "SM 频率 (MHz)",
                  "memory_clock_mhz": "显存频率 (MHz)", "cpu_pct": "进程 CPU (%)",
                  "rss_mib": "进程常驻内存 (MiB)"}
        lines += ["| 指标 | 样本 | 最小值 | 平均值 | 最大值 |", "| --- | ---: | ---: | ---: | ---: |"]
        for key, label in labels.items():
            stats = telemetry.get("metrics", {}).get(key)
            values = ("{count} | {min:g} | {mean:.2f} | {max:g}".format(**stats)
                      if stats else "未采集 | — | — | —")
            lines.append(f"| {label} | {values} |")
        if telemetry.get("error"):
            lines.extend(["", "采样停止原因 " + telemetry["error"]])
    if local:
        lines.extend(["", "## 待上卡", "",
                      "核对单张 4090 和 CUDA 环境，重新编译生产入口与固定样例，核验设备计算、"
                      "稳定性、计时和中断处理。所有设备结果以实机报告为准。"])
    lines.extend(["", "## 仍需人工核对", "",
                  "| 项目 | 验收依据 | 状态 |", "| --- | --- | --- |",
                  "| SSH 断开与重连 | 原进程仍在运行，同一份 CSV 时间连续，未重复启动 | 待验 |",
                  "| 生产任务 | 核对真实工作线程、批次交接与停止摘要，合成样例不能替代 | 待验 |",
                  "| 资源回收和费用 | 保存报告后核对 Pod 终止状态、租用时长和实际账单 | 待验 |",
                  "", "本报告仅覆盖已列测试。未验证多卡效率或正式任务吞吐量。", ""])
    return "\n".join(lines)


class Report:
    def __init__(self, out, mode):
        self.out = out
        self.start = monotonic()
        self.data = dict(mode=mode, source_commit=BASE, started=timestamp(), elapsed_seconds=0,
                         verdict="执行中，尚未验收", checks=[])
        self.write()

    def write(self):
        self.data["elapsed_seconds"] = round(monotonic() - self.start, 2)
        save(self.out / "report.json", json.dumps(self.data, ensure_ascii=False, indent=2,
                                                  allow_nan=False) + "\n")
        save(self.out / "report.md", render(self.data))

    def check(self, title, action):
        start = monotonic()
        row = dict(title=title, status="执行中", seconds=0.0, detail="等待返回")
        self.data["checks"].append(row)
        self.write()
        print(title, flush=True)
        try:
            row.update(status="通过", detail=action())
        except BaseException as error:
            message = str(error) if isinstance(error, CheckError) else type(error).__name__
            row.update(status="失败", detail=message)
            self.data["verdict"] = "未通过，后续步骤已停止"
            raise
        finally:
            row["seconds"] = round(monotonic() - start, 2)
            self.write()

    def finish(self):
        require(self.data["checks"] and all(c["status"] == "通过" for c in self.data["checks"]),
                "未完成的验收不能标记通过")
        self.data["verdict"] = ("本地准备通过，未进行 GPU 实测" if self.data["mode"] == "local"
                                else "单卡自动检查通过，人工验收项待核对")
        self.write()
