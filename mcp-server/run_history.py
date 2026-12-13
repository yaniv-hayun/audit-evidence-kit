"""Keep a snapshot of each run's confirmed findings and compare runs.

Every export_findings call saves <results_dir>/history/<UTC timestamp>-<kind>.json
with the findings' stable IDs. compare() diffs the newest snapshot of a kind
with the one before it: new, fixed, still open, and how long each open finding
has been open (from the first snapshot it appeared in).

This is the "Since last run" section of the report, and over months it is
evidence that findings are tracked and fixed.
"""

import json
from datetime import datetime, timezone
from pathlib import Path

KINDS = ("security-findings", "readiness-gaps", "control-failures")
OLD_DAYS = 30
KEEP_FIELDS = ("id", "title", "severity", "issue_type", "file")   # no evidence: snapshots stay small and secret-free


def history_dir(results_dir: str | Path) -> Path:
    return Path(results_dir).expanduser().resolve() / "history"


def save_snapshot(results_dir: str | Path, kind: str, findings: list[dict], now: datetime | None = None) -> Path:
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    now = now or datetime.now(timezone.utc)
    folder = history_dir(results_dir)
    folder.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y%m%dT%H%M%S.%fZ")
    path = folder / f"{stamp}-{kind}.json"
    path.write_text(json.dumps({
        "saved_at": now.isoformat(timespec="seconds").replace("+00:00", "Z"),
        "kind": kind,
        "findings": [{k: f.get(k) for k in KEEP_FIELDS} for f in findings],
    }, indent=2))
    return path


def snapshots(results_dir: str | Path, kind: str) -> list[dict]:
    """All snapshots of a kind, oldest first. Unreadable files are skipped."""
    out = []
    for p in sorted(history_dir(results_dir).glob(f"*-{kind}.json")):
        try:
            data = json.loads(p.read_text())
            data["_file"] = p.name
            out.append(data)
        except (OSError, json.JSONDecodeError):
            continue
    return out


def compare(results_dir: str | Path, kind: str = "security-findings", now: datetime | None = None) -> dict:
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {KINDS}")
    snaps = snapshots(results_dir, kind)
    if not snaps:
        return {"kind": kind, "runs": 0, "message": "No saved runs yet: run the audit and export findings first."}
    latest = snaps[-1]
    now = now or datetime.now(timezone.utc)

    first_seen: dict[str, str] = {}
    for s in snaps:
        for f in s["findings"]:
            first_seen.setdefault(f["id"], s["saved_at"])

    def age(fid: str) -> int:
        t = datetime.fromisoformat(first_seen[fid].replace("Z", "+00:00"))
        return (now - t).days

    current = {f["id"]: f for f in latest["findings"]}
    if len(snaps) == 1:
        return {"kind": kind, "runs": 1, "first_run": True, "latest": latest["saved_at"],
                "open": len(current),
                "message": f"First saved run: {len(current)} open. The next run will show what changed."}

    previous = snaps[-2]
    before = {f["id"]: f for f in previous["findings"]}
    new = [current[i] for i in current if i not in before]
    fixed = [before[i] for i in before if i not in current]
    still = [{**current[i], "open_days": age(i)} for i in current if i in before]
    old = [f for f in still if f["open_days"] > OLD_DAYS]
    return {
        "kind": kind,
        "runs": len(snaps),
        "first_run": False,
        "previous": previous["saved_at"],
        "latest": latest["saved_at"],
        "new": new,
        "fixed": fixed,
        "still_open": still,
        "summary": f"{len(new)} new, {len(fixed)} fixed, {len(still)} still open"
                   + (f" ({len(old)} open for more than {OLD_DAYS} days)" if old else ""),
    }
