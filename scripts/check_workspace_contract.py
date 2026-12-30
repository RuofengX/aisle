#!/usr/bin/env python3
"""检查 docs/architecture/layers.md 的内部 crate 依赖白名单与基础仓库卫生红线。

只检查内部 path 依赖（外部 crates.io 依赖不在此列）。模块拆成独立的库 crate（cache/svc/
publish）时，其自身只允许依赖其明确职责对应的下层契约；aisled（aisle-node）负责组装。
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# 与 layers.md 对齐并容纳 workspace 拆出的辅助库 crate。
ALLOWED: dict[str, set[str]] = {
    "aisle-crypto": set(),
    "aisle-proto": set(),
    "aisle-authz": {"aisle-crypto"},
    "aisle-net": {"aisle-crypto", "aisle-authz", "aisle-proto"},
    "aisle-sync": {"aisle-net", "aisle-crypto", "aisle-authz", "aisle-proto"},
    "aisle-vpn": {"aisle-net", "aisle-authz"},
    "aisle-raft": {"aisle-net", "aisle-proto", "aisle-crypto"},
    "aisle-cache": set(),
    "aisle-svc": set(),
    "aisle-publish": {"aisle-crypto", "aisle-authz"},
    "aisle-node": {
        "aisle-crypto", "aisle-proto", "aisle-authz", "aisle-net", "aisle-sync",
        "aisle-vpn", "aisle-raft", "aisle-cache", "aisle-svc", "aisle-publish",
    },
    "aisle-sdk": {"aisle-proto", "aisle-crypto"},
    "aisle-services": {"aisle-sdk"},
    "aisle-cli": {"aisle-proto", "aisle-crypto", "aisle-authz"},
}


def run(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, check=check)


def main() -> int:
    errors: list[str] = []
    meta = json.loads(run(["cargo", "metadata", "--format-version", "1", "--no-deps"]).stdout)
    internal = {pkg["name"] for pkg in meta["packages"] if pkg["manifest_path"].startswith(str(ROOT / "crates"))}

    for pkg in meta["packages"]:
        name = pkg["name"]
        if name not in internal:
            continue
        deps = {d["name"] for d in pkg["dependencies"] if d["name"] in internal and d.get("kind") != "dev"}
        allowed = ALLOWED.get(name)
        if allowed is None:
            errors.append(f"未在分层白名单登记的内部 crate：{name}")
            continue
        illegal = deps - allowed
        if illegal:
            errors.append(f"{name} 依赖了白名单之外的内部 crate：{sorted(illegal)}")

    # aisle-services 铁律：只允许依赖 aisle-sdk，不直接碰 aisled 内部 crate。
    for pkg in meta["packages"]:
        if pkg["name"] == "aisle-services":
            for target in pkg["targets"]:
                if "bin" in target["kind"] or "lib" in target["kind"]:
                    pass
            deps = {d["name"] for d in pkg["dependencies"] if d["name"] in internal and d.get("kind") != "dev"}
            if deps != {"aisle-sdk"} and deps:
                errors.append(f"aisle-services 只能依赖 aisle-sdk，实际内部依赖：{sorted(deps)}")

    # 仓库卫生：根 Cargo.lock 不被 ignore、必须存在且无冲突标记。
    if not (ROOT / "Cargo.lock").exists():
        errors.append("缺少根 Cargo.lock")
    if run(["git", "check-ignore", "-q", "Cargo.lock"], check=False).returncode == 0:
        errors.append("根 Cargo.lock 被 .gitignore 忽略（二进制 workspace 应提交 lock）")
    if run(["git", "ls-files", "--error-unmatch", "Cargo.lock"], check=False).returncode != 0:
        errors.append("根 Cargo.lock 未被 git 跟踪（二进制 workspace 应提交 lock）")

    marker_re = re.compile(r"^(<<<<<<<|\|\|\|\|\|\|\||=======$|>>>>>>>)", re.MULTILINE)
    skip_dirs = {"target", ".git", "node_modules"}
    for ext in ("*.rs", "*.toml", "*.proto"):
        for path in ROOT.glob(f"**/{ext}"):
            if any(part in skip_dirs for part in path.parts):
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
            if marker_re.search(text):
                errors.append(f"发现未解决的合并冲突标记：{path.relative_to(ROOT)}")
            for bad in ("todo!(", "unimplemented!("):
                # 测试里断言字符串中刻意提及占位宏不算（本仓库目前没有这种测试字符串）。
                if bad in text and "!bad_allow_placeholder_literals" not in text:
                    errors.append(f"{path.relative_to(ROOT)} 含禁用占位调用 {bad}")
                    break

    if errors:
        print("workspace 契约检查失败：", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1

    print(f"workspace 契约检查通过：{len(internal)} 个内部 crate，依赖 DAG 与白名单一致，无冲突标记或占位宏。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())