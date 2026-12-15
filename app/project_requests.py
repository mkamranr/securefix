"""Project requests: GitLab naming rules, the steps to push existing code, and the notification emails."""
import re
from urllib.parse import quote

from .config import settings
from .db import ProjectRequest
from .mailer import render_html

STATUSES = {"pending": "Waiting for approval", "creating": "Creating", "created": "Created", "rejected": "Rejected",
            "failed": "Creating failed", "cancelled": "Cancelled"}
FEATURE_BRANCH = "feature"
# GitLab: a project name starts with a letter, digit or underscore and may hold letters, digits, emoji, _ . + - and spaces.
NAME_RE = re.compile(r"[\w][\w .+-]{0,254}", re.UNICODE)


def check_name(name: str) -> str | None:
    """Why GitLab won't take the name, or None."""
    if not name:
        return "Enter a name for the project."
    if not NAME_RE.fullmatch(name):
        return ("Use letters, digits, spaces, underscores, dots, pluses or dashes in the name, "
                "starting with a letter, digit or underscore (at most 255 characters).")
    if not slugify(name):
        return "The name needs at least one letter or digit."
    return None


def slugify(name: str) -> str:
    """The project's URL path from its name, following GitLab's path rules: letters, digits, _ . -, no special
    character at either end or twice in a row, and not ending in .git or .atom."""
    s = re.sub(r"[^a-z0-9._-]+", "-", name.strip().lower())
    s = re.sub(r"[._-]{2,}", lambda m: m.group(0)[0], s).strip("._-")
    while s.endswith((".git", ".atom")):
        s = s.rsplit(".", 1)[0].rstrip("._-")
    return s[:255]


def push_steps(req: ProjectRequest) -> list[dict]:
    """How to put existing code in the new project: [{title, intro, commands}]."""
    url, folder, b = req.http_url, req.path, FEATURE_BRANCH
    return [
        {"title": "If your code isn't in a git repository yet",
         "intro": "Clone the new project (it has main with a README), copy your files in, and push them to a "
                  f"{b} branch.",
         "commands": "\n".join([
             f"git clone {url}",
             f"cd {folder}",
             f"git checkout -b {b}",
             "# copy your project files into this folder (add a .gitignore for build output and secrets)",
             "git add -A",
             'git commit -m "Initial import"',
             f"git push -u origin {b}"])},
        {"title": "If your code is already a git repository",
         "intro": f"Point it at the new project, bring in main's history, and push to a {b} branch. If git "
                  "reports a conflict in README.md, keep your copy: git checkout --ours README.md, git add "
                  "README.md, git commit.",
         "commands": "\n".join([
             "cd path/to/your/repository",
             f"git remote add origin {url}    # or: git remote set-url origin {url}",
             "git fetch origin",
             f"git checkout -b {b}",
             'git merge origin/main --allow-unrelated-histories -m "Merge main"',
             f"git push -u origin {b}"])},
    ]


def merge_request_url(req: ProjectRequest) -> str:
    return f"{req.web_url}/-/merge_requests/new?{quote('merge_request[source_branch]')}={FEATURE_BRANCH}"


PROTECTED_NOTE = ("main is protected: you can't push to it directly. Push to the feature branch and open a merge "
                  "request into main.")


# ------------------------------------------------------------------ emails: (subject, text, html)
# `links` holds absolute links into the app: open (the request), approve and reject (the request with the decision
# panel ready; nothing is decided until the project admin confirms there) and new (the request form).
def request_links(base: str, rid: int) -> dict:
    page = f"{base}/projects/requests/{rid}"
    return {"open": page, "approve": f"{page}?decide=approve#decide", "reject": f"{page}?decide=reject#decide",
            "new": f"{base}/projects/new"}


def _who(user) -> str:
    return f"{user.display_name} ({user.username})" if user.display_name else user.username


def _when(dt) -> str:
    return dt.strftime("%d %b %Y, %H:%M UTC") if dt else ""


def _requester(user) -> str:
    return _who(user) + (f" <{user.email}>" if user.email else "")


def _details(req: ProjectRequest, *extra: tuple) -> list[tuple[str, str, str]]:
    """(label, value, url) rows describing the request, for both the HTML table and the text version."""
    rows = [("Requested by", _requester(req.requester), ""),
            ("Requested on", _when(req.created_at), ""),
            ("Group", req.group_path, f"{settings.gitlab_url}/{req.group_path}"),
            ("Project name", req.name, ""),
            ("Address", req.full_path, ""),
            ("Description", req.description or "(none)", "")]
    return rows + [r for r in extra if r]


def _text(title: str, intro: list[str], details: list[tuple], note: tuple | None = None,
          buttons: list[tuple] = (), steps: list[dict] = (), after: list[str] = (), footer: str = "") -> str:
    """The plain-text part, with the same content as the HTML part."""
    width = max((len(r[0]) for r in details), default=0) + 2
    out = [title, "=" * len(title), "", *[p + "\n" for p in intro]]
    if details:
        out += [f"{(label + ':').ljust(width)}{value}".replace("\n", "\n" + " " * width)
                + (f" ({url})" if url and url != value else "")
                for label, value, url in details] + [""]
    if note:
        out += [f"{note[0]}:", note[1], ""]
    out += [f"{label}: {url}" for label, url, _ in buttons] + ([""] if buttons else [])
    for n, s in enumerate(steps, 1):
        out += [f"{n}. {s['title']}", s["intro"], "", *("    " + c for c in s["commands"].splitlines()), ""]
    out += [p + "\n" for p in after]
    out += ["-- ", footer or "Sent by SecureFix."]
    return "\n".join(out)


def _email(subject: str, **ctx) -> tuple[str, str, str]:
    text = _text(ctx["title"], ctx.get("intro", []), ctx.get("details", []), ctx.get("note"),
                 ctx.get("buttons", []), ctx.get("steps", []), ctx.get("after", []), ctx.get("footer", ""))
    return subject, text, render_html(**ctx)


ADMIN_FOOTER = "You get this email because you are a project admin in SecureFix."
REQUESTER_FOOTER = "You get this email because you requested this project in SecureFix."


def email_new_request(req: ProjectRequest, links: dict) -> tuple[str, str, str]:
    who = req.requester.display_name or req.requester.username
    return _email(
        f"Project request: {req.full_path} from {who}",
        pill=("New request", "new"), title=f"{who} requests a new GitLab project",
        intro=[f"Please review the request for {req.full_path}. Approving creates the project in GitLab with your "
               "own GitLab token, so you need the Maintainer or Owner role in the group."],
        details=_details(req),
        buttons=[("Approve", links["approve"], "approve"), ("Reject", links["reject"], "reject"),
                 ("Open the request", links["open"], "neutral")],
        after=["Approve and Reject open the request in SecureFix, where you confirm. Rejecting asks for remarks, "
               "which are sent to the requester."],
        footer=ADMIN_FOOTER)


def email_created(req: ProjectRequest, links: dict) -> tuple[str, str, str]:
    return _email(
        f"Approved: your project {req.full_path} is ready",
        pill=("Approved", "ok"), title=f"Your project {req.full_path} is ready",
        intro=[f"{_who(req.decider)} approved your request, and the GitLab project was created with a README on "
               "main."],
        details=[("Project", req.full_path, req.web_url), ("Approved by", _who(req.decider), ""),
                 ("Approved on", _when(req.decided_at), ""), ("Clone (HTTPS)", req.http_url, ""),
                 *([("Clone (SSH)", req.ssh_url, "")] if req.ssh_url else [])],
        note=("main is protected", f"You can't push to main directly. Push your code to a {FEATURE_BRANCH} branch "
                                   "as shown below, then open a merge request into main.", "info"),
        steps=push_steps(req),
        buttons=[("Open the project in GitLab", req.web_url, "primary"),
                 (f"Open a merge request from {FEATURE_BRANCH}", merge_request_url(req), "neutral"),
                 ("View the request", links["open"], "neutral")],
        after=["These steps are also on the request page in SecureFix."],
        footer=REQUESTER_FOOTER)


def email_rejected(req: ProjectRequest, links: dict) -> tuple[str, str, str]:
    return _email(
        f"Rejected: project request {req.full_path}",
        pill=("Rejected", "bad"), title=f"Your request for {req.full_path} was rejected",
        intro=[f"{_who(req.decider)} rejected your request on {_when(req.decided_at)}."],
        note=("Remarks", req.reason, "bad"),
        details=_details(req),
        buttons=[("Send a new request", links["new"], "primary"), ("View the request", links["open"], "neutral")],
        footer=REQUESTER_FOOTER)


def email_failed(req: ProjectRequest, links: dict) -> tuple[str, str, str]:
    return _email(
        f"Creating {req.full_path} failed",
        pill=("Creating failed", "muted"), title=f"GitLab didn't create {req.full_path}",
        intro=[f"{_who(req.decider)} approved the request, but GitLab refused to create the project. It can be "
               "approved again once the problem is fixed, for example by someone who is Maintainer or Owner of the "
               "group."],
        note=("GitLab said", req.reason, "bad"),
        details=_details(req),
        buttons=[("Try again", links["approve"], "approve"), ("Reject", links["reject"], "reject"),
                 ("Open the request", links["open"], "neutral")],
        footer=ADMIN_FOOTER)


def email_test(sender: str) -> tuple[str, str, str]:
    return _email(
        "SecureFix test email", section="Email settings",
        pill=("Test", "ok"), title="Email works",
        intro=[f"This is a test email from SecureFix, sent by {sender}. Notifications about project requests look "
               "like this."],
        footer="Sent from Admin › Email in SecureFix.")
