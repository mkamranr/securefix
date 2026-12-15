"""Project admins: people an administrator picks from a GitLab group. They are emailed about new project requests
and are the only ones who can approve or reject them (the project is created with the approver's GitLab token)."""
import json
import logging

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import app_settings
from .db import User
from .gitlab_client import GitLabClient, GitLabError

log = logging.getLogger(__name__)

GROUP = "project_admins"


def team(db: Session) -> dict:
    """{"group": GitLab group path, "group_id": int | None, "members": [{id, username, name, email}]}"""
    raw = app_settings.load(db, GROUP)
    try:
        members = json.loads(raw.get("members") or "[]")
    except ValueError:
        members = []
    group_id = raw.get("group_id") or ""
    return {"group": raw.get("group", ""), "group_id": int(group_id) if group_id.isdigit() else None,
            "members": members}


def save_team(db: Session, group: str, group_id: int | None, members: list[dict]):
    if not members:
        app_settings.clear(db, GROUP)
        return
    app_settings.save(db, GROUP, {"group": group, "group_id": str(group_id or ""), "members": json.dumps(
        [{"id": m["id"], "username": m["username"], "name": m.get("name") or m["username"],
          "email": m.get("email") or ""} for m in members])})


def is_project_admin(db: Session, user: User) -> bool:
    """Whether the user's GitLab account (from GitLab sign-in or their saved token) is on the team."""
    members = team(db)["members"]
    if user.gitlab_user_id and any(m["id"] == user.gitlab_user_id for m in members):
        return True
    name = (user.gitlab_username or "").lower()
    return bool(name) and any(m["username"].lower() == name for m in members)


def emails(db: Session) -> list[str]:
    return [m["email"] for m in team(db)["members"] if m.get("email")]


def resolve_emails(db: Session, gl: GitLabClient, members: list[dict]) -> list[dict]:
    """Adds each member's email: the one their app profile has (Windows or GitLab sign-in), else the one GitLab
    shows (their public email; the primary one too when the token is a GitLab administrator's)."""
    out = []
    for m in members:
        app_user = db.scalar(select(User).where(User.password_hash != "disabled", User.email.is_not(None),
                                                or_(User.gitlab_user_id == m["id"],
                                                    func.lower(User.gitlab_username) == m["username"].lower())))
        email = app_user.email if app_user else ""
        if not email:
            try:
                info = gl.user(m["id"])
                email = info.get("email") or info.get("public_email") or ""
            except GitLabError as exc:
                log.warning("Couldn't read the email of GitLab user %s: %s", m["username"], exc)
        out.append({**m, "email": email})
    return out
