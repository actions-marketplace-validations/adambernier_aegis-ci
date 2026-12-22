#!/usr/bin/env python3
"""Offline false-positive and latency calibration sweep for aegis-ci.

Shallow-clones a curated corpus of diverse public OSS repositories (reusing
cached clones under --cache-dir), runs `aegis-ci scan --offline --format json`,
and prints latency statistics, a rule-by-rule breakdown, and sample findings
for manual false-positive review before each release.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import math
import os
import statistics
import subprocess
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path

DEFAULT_REPOS = [
    # Rust
    "BurntSushi/ripgrep",
    "astral-sh/ruff",
    "sharkdp/bat",
    "tokio-rs/axum",
    "clap-rs/clap",
    # JS/TS
    "honojs/hono",
    "colinhacks/zod",
    "vitejs/vite",
    "trpc/trpc",
    "shadcn-ui/ui",
    # Python
    "fastapi/fastapi",
    "pydantic/pydantic",
    "encode/httpx",
    "astral-sh/uv",
    "pallets/flask",
    # Go
    "cli/cli",
    "junegunn/fzf",
    "caddyserver/caddy",
    "gin-gonic/gin",
    # AI / MCP
    "modelcontextprotocol/servers",
    "anthropics/claude-code",
    "openai/codex",
    "google-gemini/gemini-cli",
    "vercel/ai",
]


def clone_repo(repo: str, cache_dir: Path) -> tuple[str, Path | None, str | None]:
    dest = cache_dir / repo.replace("/", "__")
    if (dest / ".git").exists():
        return repo, dest, None

    url = f"https://github.com/{repo}.git"
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            [
                "git",
                "clone",
                "--depth",
                "1",
                "--single-branch",
                "--no-tags",
                "--quiet",
                url,
                str(dest),
            ],
            capture_output=True,
            text=True,
            timeout=180,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return repo, None, "clone timed out after 180s"
    except OSError as exc:
        return repo, None, f"git clone failed to start: {exc}"

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return repo, None, err
    return repo, dest, None


def scan_repo(binary: str, repo: str, repo_dir: Path) -> dict:
    start = time.perf_counter()
    try:
        proc = subprocess.run(
            [binary, "scan", "--offline", "--format", "json", str(repo_dir)],
            capture_output=True,
            text=True,
            timeout=180,
        )
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return {
            "repo": repo,
            "error": "scan timed out after 180s",
            "elapsed_ms": elapsed_ms,
        }
    elapsed_ms = (time.perf_counter() - start) * 1000.0

    if proc.returncode not in (0, 1):
        err = (proc.stderr or proc.stdout or f"exit {proc.returncode}").strip()
        return {
            "repo": repo,
            "error": f"aegis-ci exit {proc.returncode}: {err}",
            "elapsed_ms": elapsed_ms,
        }

    try:
        report = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return {
            "repo": repo,
            "error": f"invalid JSON report: {exc}",
            "elapsed_ms": elapsed_ms,
        }

    return {
        "repo": repo,
        "exit_code": proc.returncode,
        "elapsed_ms": elapsed_ms,
        "files_scanned": report.get("files_scanned", 0),
        "findings": report.get("findings", []),
        "warnings": report.get("warnings", []),
        "error": None,
    }


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil(pct * len(ordered)) - 1))
    return ordered[idx]


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run offline aegis-ci calibration sweep across real OSS repos."
    )
    parser.add_argument(
        "--bin",
        dest="binary",
        default="./target/release/aegis-ci",
        help="Path to aegis-ci binary (default: ./target/release/aegis-ci)",
    )
    parser.add_argument(
        "--cache-dir",
        default="/tmp/aegis-ci-calibration",
        help="Directory to cache shallow clones (default: /tmp/aegis-ci-calibration)",
    )
    parser.add_argument(
        "--jobs",
        type=int,
        default=4,
        help="Parallel clone workers (default: 4)",
    )
    parser.add_argument(
        "--repos",
        help="Comma-separated subset of owner/repo names to scan",
    )
    parser.add_argument(
        "--json-out",
        help="Optional path to write full JSON calibration report",
    )
    args = parser.parse_args()

    binary = str(Path(args.binary).resolve())
    if not Path(binary).is_file():
        print(f"error: binary not found at {binary}", file=sys.stderr)
        return 2

    repos = (
        [r.strip() for r in args.repos.split(",") if r.strip()]
        if args.repos
        else list(DEFAULT_REPOS)
    )
    cache_dir = Path(args.cache_dir)
    cache_dir.mkdir(parents=True, exist_ok=True)

    print(f"Preparing {len(repos)} repos in {cache_dir} (jobs={args.jobs})...")
    clone_failures: list[tuple[str, str]] = []
    cloned: list[tuple[str, Path]] = []

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = {pool.submit(clone_repo, r, cache_dir): r for r in repos}
        for fut in concurrent.futures.as_completed(futures):
            repo, dest, err = fut.result()
            if err or dest is None:
                clone_failures.append((repo, err or "unknown error"))
                print(f"  [skip] {repo}: {err}")
            else:
                cloned.append((repo, dest))

    cloned.sort(key=lambda item: item[0])

    print(f"\nScanning {len(cloned)} cloned repo(s) with {binary}...\n")
    results: list[dict] = []
    for repo, dest in cloned:
        res = scan_repo(binary, repo, dest)
        results.append(res)

    ok_results = [r for r in results if r.get("error") is None]
    scan_failures = [r for r in results if r.get("error") is not None]

    # Per-repo summary table
    print(
        f"{'REPO':<30} {'FILES':>7} {'MS':>7} {'CRIT':>5} {'HIGH':>5} {'MED':>5} {'LOW':>5}  TOP RULES"
    )
    print("-" * 110)

    rule_counts: Counter[str] = Counter()
    rule_repos: dict[str, set[str]] = defaultdict(set)
    rule_sevs: dict[str, Counter[str]] = defaultdict(Counter)
    rule_samples: dict[str, list[dict]] = defaultdict(list)

    for res in ok_results:
        sev_counts: Counter[str] = Counter()
        repo_rules: Counter[str] = Counter()
        for f in res["findings"]:
            sev = str(f.get("severity", "unknown")).lower()
            rid = str(f.get("rule_id", "unknown"))
            sev_counts[sev] += 1
            repo_rules[rid] += 1
            rule_counts[rid] += 1
            rule_repos[rid].add(res["repo"])
            rule_sevs[rid][sev] += 1
            if len(rule_samples[rid]) < 5:
                rule_samples[rid].append(
                    {
                        "repo": res["repo"],
                        "path": f.get("path", ""),
                        "line": f.get("line"),
                        "severity": sev,
                        "title": f.get("title", ""),
                        "message": f.get("message", ""),
                    }
                )
        top = ", ".join(f"{k}:{v}" for k, v in repo_rules.most_common(3)) or "-"
        print(
            f"{res['repo']:<30} {res['files_scanned']:>7} {res['elapsed_ms']:>7.1f} "
            f"{sev_counts['critical']:>5} {sev_counts['high']:>5} {sev_counts['medium']:>5} "
            f"{sev_counts['low']:>5}  {top}"
        )

    for res in scan_failures:
        print(f"{res['repo']:<30} ERROR: {res['error']}")

    # Latency summary
    latencies = [r["elapsed_ms"] for r in ok_results]
    total_files = sum(r["files_scanned"] for r in ok_results)
    total_ms = sum(latencies)
    total_findings = sum(rule_counts.values())

    print("\nLatency & Coverage Summary:")
    print(f"  Repos scanned:  {len(ok_results)}/{len(repos)} (clone failures: {len(clone_failures)}, scan failures: {len(scan_failures)})")
    print(f"  Total files:    {total_files}")
    print(f"  Total findings: {total_findings}")
    if latencies:
        print(f"  Total scan ms:  {total_ms:.1f} ms")
        print(f"  Median ms:      {statistics.median(latencies):.1f} ms")
        print(f"  P95 ms:         {percentile(latencies, 0.95):.1f} ms")
        print(f"  Max ms:         {max(latencies):.1f} ms")

    # Rule breakdown
    print("\nRule Breakdown:")
    print(f"{'RULE ID':<42} {'COUNT':>6} {'REPOS':>6}  SEVERITIES")
    print("-" * 86)
    for rid, count in rule_counts.most_common():
        sevs = ", ".join(f"{s}={n}" for s, n in rule_sevs[rid].most_common())
        print(f"{rid:<42} {count:>6} {len(rule_repos[rid]):>6}  {sevs}")

    # Detailed samples for non-unpinned-action rules
    interesting = [
        rid for rid, _ in rule_counts.most_common() if not rid.startswith("actions/unpinned-")
    ]
    if interesting:
        print("\nSample Findings (non-actions/unpinned-* rules, up to 5 per rule):")
        for rid in interesting:
            print(f"\n  [{rid}] ({rule_counts[rid]} total across {len(rule_repos[rid])} repo(s))")
            for sample in rule_samples[rid]:
                loc = f"{sample['path']}:{sample['line']}" if sample["line"] else sample["path"]
                msg = sample["message"].replace("\n", " ")
                if len(msg) > 180:
                    msg = msg[:177] + "..."
                print(f"    - ({sample['severity']}) {sample['repo']} :: {loc}")
                print(f"      {msg}")

    if args.json_out:
        payload = {
            "binary": binary,
            "cache_dir": str(cache_dir),
            "repos_requested": repos,
            "clone_failures": [{"repo": r, "error": e} for r, e in clone_failures],
            "summary": {
                "repos_scanned": len(ok_results),
                "total_files": total_files,
                "total_findings": total_findings,
                "total_ms": total_ms,
                "median_ms": statistics.median(latencies) if latencies else 0.0,
                "p95_ms": percentile(latencies, 0.95) if latencies else 0.0,
                "max_ms": max(latencies) if latencies else 0.0,
                "rule_counts": dict(rule_counts),
            },
            "results": results,
        }
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"\nWrote JSON report to {out_path}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
