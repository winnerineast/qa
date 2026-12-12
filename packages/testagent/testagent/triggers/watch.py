"""Headless git commit queue and polling watcher (read-only on target repo)."""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Callable

from testagent.contracts import TargetProfile, utc_now_iso
from testagent.paths import get_target_dir
from testagent.repo_reader import resolve_ref


def queue_path_for_target(target: str) -> Path:
    """Return local JSONL commit queue path under TESTAGENT_HOME/<target>/."""
    return get_target_dir(target) / "queue.jsonl"


def enqueue_sha(target: str, sha: str, *, reason: str = "hook") -> Path:
    """Append a queued commit SHA for `target` without touching the target repository."""
    qpath = queue_path_for_target(target)
    qpath.parent.mkdir(parents=True, exist_ok=True)
    record = {"sha": sha.strip(), "reason": reason, "queued_at": utc_now_iso()}
    with qpath.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    return qpath


def drain_queue(target: str) -> list[dict[str, str]]:
    """Read and clear queued SHAs for `target`, preserving first-seen order."""
    qpath = queue_path_for_target(target)
    if not qpath.is_file():
        return []
    raw_lines = qpath.read_text(encoding="utf-8", errors="replace").splitlines()
    qpath.unlink(missing_ok=True)
    seen: set[str] = set()
    entries: list[dict[str, str]] = []
    for ln in raw_lines:
        stripped = ln.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
        except json.JSONDecodeError:
            continue
        sha = str(obj.get("sha") or "").strip()
        if sha and sha not in seen:
            seen.add(sha)
            entries.append(
                {
                    "sha": sha,
                    "reason": str(obj.get("reason") or "hook"),
                    "queued_at": str(obj.get("queued_at") or ""),
                }
            )
    return entries


def watch_target(
    profile: TargetProfile,
    *,
    interval_s: float = 30.0,
    max_cycles: int | None = None,
    on_sha: Callable[[str], None],
) -> int:
    """Poll `queue.jsonl` and read-only `git rev-parse HEAD`, invoking `on_sha` on new commits."""
    repo = Path(profile.repo)
    eff_ref = profile.default_ref or "HEAD"
    last_seen = resolve_ref(repo, eff_ref)
    triggered = 0
    cycle = 0
    while max_cycles is None or cycle < max_cycles:
        cycle += 1
        seen_this_cycle: set[str] = set()
        for item in drain_queue(profile.name):
            sha = item["sha"]
            seen_this_cycle.add(sha)
            on_sha(sha)
            triggered += 1

        cur = resolve_ref(repo, eff_ref)
        if cur != last_seen:
            last_seen = cur
            if cur not in seen_this_cycle:
                on_sha(cur)
                triggered += 1

        if interval_s > 0 and (max_cycles is None or cycle < max_cycles):
            time.sleep(interval_s)
    return triggered
