"""Build a minimal, reproducible device test kit from a closed file list."""
import hashlib
import io
import tarfile
from pathlib import Path

from report import CheckError, require

ROOT = Path(__file__).resolve().parents[2]
SOURCE_DIGEST = "3ac0ef016f0f9a80c87616e8a730d219d15e780cbe8f14d0b6750a01a6ee5cb7"
SOURCES = tuple(sorted("src/" + name for name in """
    address.h contract_address.h contract_address2.h contract_address3.h
    cpu_curve_math.h cpu_keccak.h cpu_math.h curve_math.h keccak.h main.cu
    math.h pattern_mask.h result_file.h run_log.h run_options.h run_state.h runs.h
    secure_rand.h split_key.h structures.h
""".split()))
KIT = SOURCES + tuple("tests/phase2/" + name for name in (
    "bundle.py", "device_check.cu", "monitor.py", "report.py", "run.py", "README.md", "ACCEPTANCE.md",
))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_member(root, name):
    path = root / name
    if path.is_symlink() or any((root / p).is_symlink() for p in path.relative_to(root).parents):
        raise CheckError("交付目录中不允许符号链接")
    require(path.is_file() and path.stat().st_size < 1_000_000, "交付文件缺失或过大")
    return path.read_bytes()


def manifest(files, names):
    return "".join(f"{sha(files[name])}  {name}\n" for name in names).encode()


def inputs(root=ROOT):
    files = {name: read_member(root, name) for name in KIT}
    require(sha(manifest(files, SOURCES)) == SOURCE_DIGEST, "生产源码与固定基线不一致")
    files["SHA256SUMS"] = manifest(files, KIT)
    return files


def verify(root=ROOT):
    files = inputs(root)
    require(files["SHA256SUMS"] == read_member(root, "SHA256SUMS"), "验收包校验失败")
    return f"清单与源码基线均匹配，共 {len(KIT)} 个文件"


def pack(target):
    files = inputs()
    with tarfile.open(target, "x") as tar:
        for name, content in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(content)
            entry.mode = 0o600
            tar.addfile(entry, io.BytesIO(content))
    with tarfile.open(target, "r") as tar:
        require(tar.getnames() == list(files), "归档内容不符合白名单")
        for member in tar:
            require(member.isfile() and tar.extractfile(member).read() == files[member.name],
                    "归档回读不一致")
    return sha(target.read_bytes())
