"""Findings across analyses and projects: each vulnerability once, from its latest analysis, and what was done about
it in GitLab (for the Findings page and the Home counts)."""
from types import SimpleNamespace

from sqlalchemy import func, select
from sqlalchemy.orm import Session, contains_eager, load_only

from .analyzer import SEVERITIES
from .db import AnalysisJob, Finding
from .prompts import _own_fix_mr, _posted_action

VERDICTS = ("true_positive", "needs_review", "false_positive")
_CHUNK = 500


def latest(db: Session, where) -> list[Finding]:
    """The finished finding with a verdict from the most recent analysis of each vulnerability (finding UUID in a
    project), among the analyses matching `where` (a condition on AnalysisJob). Finding ids grow with each analysis,
    so the largest id is the latest."""
    newest = (select(func.max(Finding.id)).join(AnalysisJob)
              .where(where, Finding.status == "done", Finding.verdict.is_not(None))
              .group_by(AnalysisJob.project_id, Finding.uuid))
    q = (select(Finding).join(Finding.job).where(Finding.id.in_(newest))
         .options(load_only(Finding.id, Finding.job_id, Finding.uuid, Finding.title, Finding.severity, Finding.file,
                            Finding.start_line, Finding.verdict, Finding.confidence, Finding.actions),
                  contains_eager(Finding.job)))
    return list(db.scalars(q).unique().all())


def _dismissed(actions) -> dict | None:
    return next((a for a in actions or [] if str(a.get("type", "")).startswith("dismissed")), None)


def handled(db: Session, findings: list[Finding]) -> dict[tuple[int, str], dict]:
    """What was done about each vulnerability in GitLab, by any analysis of it and any user:
    {(project_id, uuid): {kind: issue|mr|dismissed, label, url, by, at}}. An issue counts first, then a fix merge
    request, then a dismissal."""
    keys = {(f.job.project_id, f.uuid) for f in findings}
    uuids = sorted({u for _, u in keys})
    found: dict[tuple[int, str], dict] = {}
    rank = {"issue": 0, "mr": 1, "dismissed": 2}
    for i in range(0, len(uuids), _CHUNK):
        rows = db.execute(select(AnalysisJob.project_id, Finding.uuid, Finding.actions).join(AnalysisJob)
                          .where(Finding.uuid.in_(uuids[i:i + _CHUNK])))
        for pid, uuid, actions in rows:
            if (pid, uuid) not in keys or not actions:
                continue
            for kind, a in (("issue", _posted_action(actions)),
                            ("mr", _own_fix_mr(SimpleNamespace(actions=actions))),
                            ("dismissed", _dismissed(actions))):
                old = found.get((pid, uuid))
                if not a or (old and rank[old["kind"]] <= rank[kind]):
                    continue
                label = {"issue": f"Issue #{a['issue_iid']}" if a.get("issue_iid") else "Issue",
                         "mr": f"MR !{a['mr_iid']}" if a.get("mr_iid") else "Merge request",
                         "dismissed": "Dismissed"}[kind]
                found[(pid, uuid)] = {"kind": kind, "label": label, "url": a.get("url"), "by": a.get("by"),
                                      "at": a.get("at")}
    return found


def sort_key(f: Finding):
    """Most severe first, then the newest analysis."""
    sev = SEVERITIES.index(f.severity) if f.severity in SEVERITIES else len(SEVERITIES)
    return sev, -f.job_id, f.id


def counts(findings: list[Finding], done: dict) -> dict[str, dict[str, int]]:
    """{verdict: {all, todo, handled}} for the given latest findings."""
    out = {v: {"all": 0, "todo": 0, "handled": 0} for v in VERDICTS}
    for f in findings:
        c = out.setdefault(f.verdict, {"all": 0, "todo": 0, "handled": 0})
        c["all"] += 1
        c["handled" if (f.job.project_id, f.uuid) in done else "todo"] += 1
    return out
