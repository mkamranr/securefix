"""Web app: sign-in, per-user GitLab token settings, commit picker, job results and write-back actions."""
import logging
import os
import re
import secrets
import time
from contextlib import asynccontextmanager
from typing import Literal
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup, escape
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import findings_view, gitlab_oauth, ldap_auth, mailer, project_admins, prompts, report, security_team, worker
from . import project_requests as preq
from .analyzer import DEFAULT_SEVERITIES, SEVERITIES
from .config import settings
from .db import AnalysisJob, Finding, ProjectConfig, ProjectRequest, SessionLocal, User, get_db, init_db, utcnow
from .gitlab_client import GitLabClient, GitLabError
from .llm_client import (CONTEXT_BUDGET_RANGE, MAX_TOKENS_RANGE, LLMClient, llm_config, llm_overrides,
                         reset_llm_config, save_llm_config)
from .patcher import EditError, apply_edits
from .security import SESSION_SECRET, decrypt_token, encrypt_token, hash_password, mask_token, verify_password

logging.basicConfig(level=os.getenv("VT_LOG_LEVEL", "INFO"),
                    format="%(asctime)s %(levelname)s %(name)s: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # request URLs at INFO are noise
log = logging.getLogger(__name__)
BASE = Path(__file__).parent
USERNAME_RE = r"[a-z0-9._-]{3,80}"


@asynccontextmanager
async def lifespan(_app):
    init_db()
    if os.getenv("VT_EMBEDDED_WORKER", "true").lower() != "false":
        worker.start()
    yield
    worker.stop()


app = FastAPI(title="Vulnerability triage", lifespan=lifespan, docs_url=None, redoc_url=None)
app.add_middleware(SessionMiddleware, secret_key=SESSION_SECRET, session_cookie="vt_session",
                   same_site="strict", https_only=settings.session_cookie_secure, max_age=12 * 3600)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")
templates.env.filters["ago"] = lambda d: d.strftime("%Y-%m-%d %H:%M UTC") if d else ""
templates.env.globals["icon"] = lambda name, cls="i": Markup(
    f'<svg class="{escape(cls)}" aria-hidden="true" focusable="false"><use href="/static/icons.svg#{escape(name)}"/></svg>')


# ------------------------------------------------------------------ auth helpers
class NeedsLogin(Exception):
    pass


NEXT_COOKIE = "vt_next"
_NEXT_RE = re.compile(r"/(?![/\\])[!-~]*")  # a path in this app: not //host or /\host, printable ASCII


def _next_target(request: Request) -> str | None:
    """Where to go after signing in: the page that asked for it, if it is a path in this app."""
    target = request.cookies.get(NEXT_COOKIE) or ""
    return target if _NEXT_RE.fullmatch(target) and "\\" not in target else None


def _after_login(request: Request, default: str) -> RedirectResponse:
    r = RedirectResponse(_next_target(request) or default, status_code=303)
    r.delete_cookie(NEXT_COOKIE, path="/")
    return r


@app.exception_handler(NeedsLogin)
async def _needs_login(request: Request, _exc):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "Sign in again; your session has ended."}, status_code=401)
    if request.method != "GET":
        return RedirectResponse("/login", status_code=303)
    # Remember the page (e.g. a link in an email), then hop through /resume: the session cookie is SameSite=Strict,
    # so it isn't sent when the link was opened from another site (webmail), but it is on this same-site hop.
    target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    r = HTMLResponse('<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url=/resume">'
                     '<title>SecureFix</title><p>Opening SecureFix… <a href="/resume">Continue</a></p>')
    if _NEXT_RE.fullmatch(target):
        r.set_cookie(NEXT_COOKIE, target, max_age=900, httponly=True, samesite="lax",
                     secure=settings.session_cookie_secure, path="/")
    return r


@app.get("/resume")
def resume(request: Request, db: Session = Depends(get_db)):
    """Back to the remembered page when signed in, else to the sign-in page (which returns there afterwards)."""
    uid = request.session.get("uid")
    if uid and db.get(User, uid):
        return _after_login(request, "/")
    return RedirectResponse("/login", status_code=303)


@app.exception_handler(GitLabError)
async def _gitlab_error(_request: Request, exc: GitLabError):
    return JSONResponse({"detail": str(exc)}, status_code=502 if exc.status in (None, 500) else exc.status)


def csrf_token(request: Request) -> str:
    if "csrf" not in request.session:
        request.session["csrf"] = secrets.token_urlsafe(32)
    return request.session["csrf"]


def check_csrf(request: Request, form_value: str | None = None):
    expected = request.session.get("csrf")
    sent = form_value or request.headers.get("x-csrf-token")
    if not expected or not sent or not secrets.compare_digest(expected, sent):
        raise HTTPException(403, "The form expired. Reload the page and try again.")


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if not user:
        raise NeedsLogin()
    return user


def admin_user(user: User = Depends(current_user)) -> User:
    if not user.is_admin:
        raise HTTPException(403, "Only administrators can do this.")
    return user


def gitlab_for(user: User) -> GitLabClient:
    if not user.gitlab_token_enc:
        raise HTTPException(400, "Add your GitLab token in Settings first.")
    try:  # a GitLab sign-in token is renewed here when it is about to expire
        return GitLabClient(gitlab_oauth.token_for(user.id), user.gitlab_token_type,
                            refresh=gitlab_oauth.refresher(user.id))
    except (ValueError, gitlab_oauth.OAuthError) as exc:
        raise HTTPException(400, str(exc)) from exc


def back_to_settings(saved: str = "", error: str = "") -> RedirectResponse:
    q = urlencode({k: v for k, v in (("saved", saved), ("error", error)) if v})
    return RedirectResponse(f"/settings?{q}", status_code=303)


def back_to_admin(section: str, saved: str = "", error: str = "") -> RedirectResponse:
    q = urlencode({k: v for k, v in (("saved", saved), ("error", error)) if v})
    return RedirectResponse(f"/admin/{section}" + (f"?{q}" if q else ""), status_code=303)


def _sidebar(user: User | None) -> dict:
    """What the sidebar needs on every page: whether the user approves project requests, and how many wait."""
    if not user:
        return {}
    with SessionLocal() as db:
        approver = project_admins.is_project_admin(db, user)
        waiting = db.scalar(select(func.count(ProjectRequest.id))
                            .where(ProjectRequest.status.in_(["pending", "failed"]))) if approver else 0
    return {"is_project_admin": approver, "requests_waiting": waiting or 0}


def render(request: Request, name: str, user: User | None, **ctx):
    return templates.TemplateResponse(request, name, {"user": user, "csrf": csrf_token(request),
                                                      "gitlab_url": settings.gitlab_url, "sidebar": _sidebar(user), **ctx})


# ------------------------------------------------------------------ sign in / register
def _first_run(db: Session) -> bool:
    return db.scalar(select(func.count(User.id))) == 0


@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request, db: Session = Depends(get_db)):
    if _first_run(db):  # the only self-service account: the first administrator
        return RedirectResponse("/register", status_code=303)
    return render(request, "auth.html", None, mode="login", windows=ldap_auth.is_enabled(db),
                  gitlab_signin=gitlab_oauth.is_enabled(db))


@app.post("/login")
def login(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form(""),
          db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    raw = username.strip()
    windows = ldap_auth.is_enabled(db)

    def fail(message: str = "Username or password is wrong."):
        return render(request, "auth.html", None, mode="login", error=message, windows=windows, username=raw,
                      gitlab_signin=gitlab_oauth.is_enabled(db))

    user = db.scalar(select(User).where(User.username == raw.lower()))
    if user and user.is_gitlab:
        return fail("This account signs in with GitLab. Use Sign in with GitLab.")
    if user and not user.is_windows:
        if not verify_password(password, user.password_hash):
            return fail()
    elif windows:
        try:
            found = ldap_auth.authenticate(ldap_auth.ldap_config(db), raw, password)
        except ldap_auth.LDAPAuthError as exc:
            return fail(str(exc))
        user = db.scalar(select(User).where(User.username == found.username))
        if user and not user.is_windows:
            return fail("A local account with this username already exists, so Windows sign-in can't use it. "
                        "Ask an administrator.")
        if not user:  # first Windows sign-in: create the profile
            user = User(username=found.username, password_hash="windows", auth_source="ldap", is_admin=False)
            db.add(user)
            log.info("Created a profile for Windows user %s (%s)", found.username, found.dn)
        user.display_name, user.email = found.display_name, found.email
        if found.is_admin is not None:  # an admin group is configured: it decides the role
            user.is_admin = found.is_admin
    else:
        return fail()
    user.last_login_at = utcnow()
    db.commit()
    request.session.clear()
    request.session["uid"] = user.id
    return _after_login(request, "/" if user.gitlab_token_enc else "/settings")


def _signed_in_page(target: str) -> HTMLResponse:
    """GitLab sends the browser back cross-site, so the SameSite=Strict session cookie set now would not reach a
    redirect in the same chain. A same-site hop through this page lets it through."""
    return HTMLResponse(f'<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="0;url={target}">'
                        f'<title>Signing in · SecureFix</title><p>Signing you in… <a href="{target}">Continue</a></p>')


@app.get("/login/gitlab")
def gitlab_signin(request: Request, db: Session = Depends(get_db)):
    if not gitlab_oauth.is_enabled(db):
        raise HTTPException(404, "Sign in with GitLab isn't set up.")
    cfg = gitlab_oauth.oauth_config(db)
    url, sealed = gitlab_oauth.start(cfg, gitlab_oauth.redirect_uri(cfg, str(request.base_url)))
    r = RedirectResponse(url, status_code=303)
    r.set_cookie("vt_oauth", sealed, max_age=gitlab_oauth.FLOW_TTL_S, httponly=True, samesite="lax",
                 secure=settings.session_cookie_secure, path="/login/gitlab")
    return r


@app.get(gitlab_oauth.CALLBACK_PATH)
def gitlab_callback(request: Request, code: str = "", state: str = "", error: str = "",
                    error_description: str = "", db: Session = Depends(get_db)):
    def fail(message: str):  # shown here rather than passed in a URL, so no one can craft the message
        r = render(request, "auth.html", None, mode="login", error=message, windows=ldap_auth.is_enabled(db),
                   gitlab_signin=gitlab_oauth.is_enabled(db))
        r.status_code = 400
        r.delete_cookie("vt_oauth", path="/login/gitlab")
        return r

    if not gitlab_oauth.is_enabled(db):
        raise HTTPException(404, "Sign in with GitLab isn't set up.")
    if error:  # e.g. the user chose Deny in GitLab
        return fail(f"GitLab sign-in was cancelled ({error_description or error}).")
    cfg = gitlab_oauth.oauth_config(db)
    callback = gitlab_oauth.redirect_uri(cfg, str(request.base_url))
    try:
        verifier = gitlab_oauth.verifier_for(request.cookies.get("vt_oauth"), state)
        tokens = gitlab_oauth.exchange_code(cfg, code, verifier, callback)
        with GitLabClient(tokens["access_token"], "oauth") as gl:
            me = gl.current_user()
    except (gitlab_oauth.OAuthError, GitLabError) as exc:
        return fail(str(exc))
    if me.get("state", "active") != "active":
        return fail("Your GitLab account isn't active.")
    username = str(me.get("username") or "").lower()
    user = db.scalar(select(User).where(User.gitlab_user_id == me["id"], User.password_hash != "disabled"))
    if user is None:
        user = db.scalar(select(User).where(User.username == username))
        if user and not user.is_windows:
            # Linking a local account by name would let whoever owns that GitLab name take it over.
            return fail("A local account with this username already exists, so GitLab sign-in can't use it. "
                        "Ask an administrator.")
        if user is None:
            if not re.fullmatch(USERNAME_RE, username):
                return fail("Your GitLab username can't be used here. Ask an administrator.")
            user = User(username=username, password_hash="gitlab", auth_source="gitlab", is_admin=False)
            db.add(user)
            log.info("Created a profile for GitLab user %s (id %s)", username, me["id"])
    user.gitlab_user_id = me["id"]
    user.gitlab_username = me.get("username")
    user.display_name = me.get("name") or user.display_name
    user.email = me.get("email") or me.get("public_email") or user.email
    gitlab_oauth.store_tokens(user, tokens)
    user.last_login_at = utcnow()
    db.commit()
    _forget_access(user.id)
    request.session.clear()
    request.session["uid"] = user.id
    r = _signed_in_page(escape(_next_target(request) or "/"))
    r.delete_cookie("vt_oauth", path="/login/gitlab")
    r.delete_cookie(NEXT_COOKIE, path="/")
    return r


@app.get("/register", response_class=HTMLResponse)
def register_page(request: Request, db: Session = Depends(get_db)):
    if not _first_run(db):
        return RedirectResponse("/login", status_code=303)
    return render(request, "auth.html", None, mode="register")


@app.post("/register")
def register(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form(""),
             db: Session = Depends(get_db)):
    """Only creates the first administrator. Later accounts come from the Admin page or Windows sign-in."""
    check_csrf(request, csrf)
    if not _first_run(db):
        raise HTTPException(403, "Accounts are created by an administrator, or on first Windows sign-in.")
    username = username.strip().lower()
    error = None
    if not re.fullmatch(USERNAME_RE, username):
        error = "Use 3–80 letters, digits, dots, dashes or underscores for the username."
    elif len(password) < 12:
        error = "Use a password of at least 12 characters."
    if error:
        return render(request, "auth.html", None, mode="register", error=error, username=username)
    user = User(username=username, password_hash=hash_password(password), is_admin=True, last_login_at=utcnow())
    db.add(user)
    db.commit()
    request.session.clear()
    request.session["uid"] = user.id
    return RedirectResponse("/settings", status_code=303)


@app.post("/logout")
def logout(request: Request, csrf: str = Form("")):
    check_csrf(request, csrf)
    request.session.clear()
    return RedirectResponse("/login", status_code=303)


# ------------------------------------------------------------------ settings
@app.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                  saved: str = "", error: str = ""):
    masked = None
    if user.gitlab_token_enc:
        try:
            masked = mask_token(decrypt_token(user.gitlab_token_enc))
        except ValueError:
            masked = "unreadable — enter it again"
    return render(request, "settings.html", user, masked=masked, saved=saved, error=error,
                  gitlab_signin=gitlab_oauth.is_enabled(db))


@app.post("/settings/token")
def save_token(request: Request, token: str = Form(...), token_type: str = Form("access_token"),
               csrf: str = Form(""), user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    token = token.strip()
    token_type = "oauth" if token_type == "oauth" else "access_token"
    try:
        with GitLabClient(token, token_type) as gl:
            me = gl.current_user()
            scopes = gl.token_scopes()
    except GitLabError as exc:
        return back_to_settings(error=str(exc))
    if scopes and not ({"api"} & set(scopes) or {"read_api"} & set(scopes)):
        return back_to_settings(error="The token needs the read_api scope (api to write back to GitLab).")
    user.gitlab_token_enc = encrypt_token(token)
    user.gitlab_token_type = token_type
    user.gitlab_refresh_enc = user.gitlab_token_expires_at = None  # a pasted token replaces a GitLab sign-in token
    user.gitlab_username = me.get("username")
    db.commit()
    _forget_access(user.id)  # project roles are checked again with the new token
    note = "" if not scopes or "api" in scopes else " It can read but not write back; add the api scope for issues and merge requests."
    return back_to_settings(saved=f"Connected to GitLab as {me.get('username')}.{note}")


@app.post("/settings/token/delete")
def delete_token(request: Request, csrf: str = Form(""), user: User = Depends(current_user),
                 db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    user.gitlab_token_enc, user.gitlab_username = None, None
    user.gitlab_refresh_enc = user.gitlab_token_expires_at = None
    db.commit()
    _forget_access(user.id)
    return back_to_settings(saved="Token removed.")


@app.post("/settings/password")
def change_password(request: Request, current: str = Form(...), new: str = Form(...), csrf: str = Form(""),
                    user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    if user.is_windows:
        return back_to_settings(error="You sign in with your Windows account; change its password in Windows.")
    if user.is_gitlab:
        return back_to_settings(error="You sign in with GitLab; change your password there.")
    if not verify_password(current, user.password_hash):
        return back_to_settings(error="Your current password is wrong.")
    if len(new) < 12:
        return back_to_settings(error="Use a password of at least 12 characters.")
    user.password_hash = hash_password(new)
    db.commit()
    return back_to_settings(saved="Password changed.")


# ------------------------------------------------------------------ admin
ADMIN_SECTIONS = ("model", "gitlab", "security-team", "project-admins", "email", "windows", "users")


@app.get("/admin")
def admin_home(user: User = Depends(admin_user)):
    return RedirectResponse("/admin/model", status_code=303)


@app.get("/admin/{section}", response_class=HTMLResponse)
def admin_page(section: str, request: Request, user: User = Depends(admin_user), db: Session = Depends(get_db),
               saved: str = "", error: str = ""):
    if section not in ADMIN_SECTIONS:
        raise HTTPException(404, "No such admin page.")
    ctx = {}
    if section == "model":
        cfg = llm_config(db)  # secrets never go to the page, only whether one is saved
        ctx["llm"] = {**cfg, "api_key": None, "has_key": bool(cfg["api_key"]) and cfg["api_key"] != "EMPTY",
                      "overridden": bool(llm_overrides(db))}
    elif section == "gitlab":
        oauth = gitlab_oauth.oauth_config(db)
        ctx["oauth"] = {**oauth, "has_secret": bool(oauth["secret"]), "secret": None,
                        "ready": gitlab_oauth.is_enabled(db),
                        "callback": gitlab_oauth.redirect_uri(oauth, str(request.base_url))}
    elif section == "security-team":
        ctx["team"] = security_team.team(db)
        ctx["has_token"] = bool(user.gitlab_token_enc)
    elif section == "project-admins":
        ctx["team"] = project_admins.team(db)
        ctx["has_token"] = bool(user.gitlab_token_enc)
        ctx["mail_ready"] = mailer.is_configured(mailer.smtp_config(db))
    elif section == "email":
        cfg = mailer.smtp_config(db)  # the password never goes to the page, only whether one is saved
        ctx["smtp"] = {**cfg, "password": None, "has_password": bool(cfg["password"]),
                       "ready": mailer.is_configured(cfg)}
    else:  # the users page notes when the Windows admin group sets roles
        ldap = ldap_auth.ldap_config(db)
        ctx["ldap"] = {**ldap, "has_bind_password": bool(ldap["bind_password"]), "bind_password": None}
        if section == "users":
            ctx["users"] = db.scalars(select(User).where(User.password_hash != "disabled").order_by(User.username)).all()
    return render(request, f"admin/{section.replace('-', '_')}.html", user, section=section, saved=saved, error=error, **ctx)


@app.post("/admin/llm")
def save_llm(request: Request, base_url: str = Form(...), model: str = Form(...), api_key: str = Form(""),
             clear_key: str = Form(""), structured_output: str = Form(""), timeout_s: str = Form("900"),
             parallel: str = Form(""), max_tokens: str = Form(""), thinking: str = Form(""),
             context_budget: str = Form(""), csrf: str = Form(""),
             user: User = Depends(admin_user),
             db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    base_url, model = base_url.strip().rstrip("/"), model.strip()
    if not re.fullmatch(r"https?://\S+", base_url):
        return back_to_admin("model", error="The vLLM URL must start with http:// or https://, e.g. http://vllm.internal:8000/v1.")
    if not model:
        return back_to_admin("model", error="Enter the served model name.")
    if not timeout_s.strip().isdigit() or not 10 <= int(timeout_s) <= 3600:
        return back_to_admin("model", error="Use a timeout between 10 and 3600 seconds.")
    parallel = parallel.strip()
    if parallel and (not parallel.isdigit() or not 1 <= int(parallel) <= 32):
        return back_to_admin("model", error="Use between 1 and 32 parallel requests.")
    max_tokens = max_tokens.strip()
    low, high = MAX_TOKENS_RANGE
    if max_tokens and (not max_tokens.isdigit() or not low <= int(max_tokens) <= high):
        return back_to_admin("model", error=f"Use a reply limit between {low} and {high} tokens.")
    context_budget = context_budget.strip().replace(",", "")
    low, high = CONTEXT_BUDGET_RANGE
    if context_budget and (not context_budget.isdigit() or not low <= int(context_budget) <= high):
        return back_to_admin("model", error=f"Use a code budget between {low} and {high} tokens.")
    key = "EMPTY" if clear_key else (api_key.strip() or None)
    save_llm_config(db, base_url, model, bool(structured_output), int(timeout_s), key,
                    int(parallel) if parallel else None, int(max_tokens) if max_tokens else None,
                    thinking == "on" if thinking in ("on", "off") else None,
                    int(context_budget) if context_budget else None)
    log.info("%s changed the vLLM settings (%s, %s, %s parallel)", user.username, base_url, model, parallel or "default")
    return back_to_admin("model", saved="Model settings saved. New analyses use them; running ones keep the old settings.")


@app.post("/admin/llm/reset")
def reset_llm(request: Request, csrf: str = Form(""), user: User = Depends(admin_user),
              db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    reset_llm_config(db)
    return back_to_admin("model", saved="Model settings reset to the values in .env.")


def _ldap_form(enabled: str, server_url: str, start_tls: str, verify_cert: str, domain: str, base_dn: str,
               bind_dn: str, user_filter: str, required_group: str, admin_group: str) -> tuple[dict, str]:
    values = {"enabled": bool(enabled), "server_url": server_url.strip().rstrip("/"), "start_tls": bool(start_tls),
              "verify_cert": bool(verify_cert), "domain": domain.strip().lstrip("@"), "base_dn": base_dn.strip(),
              "bind_dn": bind_dn.strip(), "user_filter": user_filter.strip() or ldap_auth.DEFAULT_FILTER,
              "required_group": required_group.strip(), "admin_group": admin_group.strip()}
    error = ""
    if values["server_url"] and not re.fullmatch(r"ldaps?://[^\s/]+", values["server_url"]):
        error = "The server URL must look like ldaps://dc01.corp.example.com:636 or ldap://dc01.corp.example.com:389."
    elif "{username}" not in values["user_filter"]:
        error = "The user filter must contain {username}."
    elif values["enabled"] and not (values["server_url"] and values["base_dn"]):
        error = "To turn Windows sign-in on, enter at least the server URL and the base DN."
    elif values["enabled"] and not (values["bind_dn"] or values["domain"]):
        error = "Enter a service account, or the domain users sign in with (e.g. corp.example.com)."
    return values, error


@app.post("/admin/ldap")
def save_ldap(request: Request, enabled: str = Form(""), server_url: str = Form(""), start_tls: str = Form(""),
              verify_cert: str = Form(""), domain: str = Form(""), base_dn: str = Form(""), bind_dn: str = Form(""),
              bind_password: str = Form(""), clear_bind_password: str = Form(""), user_filter: str = Form(""),
              required_group: str = Form(""), admin_group: str = Form(""), csrf: str = Form(""),
              user: User = Depends(admin_user), db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    values, error = _ldap_form(enabled, server_url, start_tls, verify_cert, domain, base_dn, bind_dn, user_filter,
                               required_group, admin_group)
    if error:
        return back_to_admin("windows", error=error)
    password = "" if clear_bind_password else (bind_password or None)
    ldap_auth.save_ldap_config(db, values, password)
    log.info("%s changed the Windows sign-in settings (enabled=%s, %s)", user.username, values["enabled"],
             values["server_url"])
    state = "on" if values["enabled"] else "off"
    return back_to_admin("windows", saved=f"Windows sign-in settings saved. Windows sign-in is {state}.")


@app.post("/admin/gitlab-signin")
def save_gitlab_signin(request: Request, enabled: str = Form(""), app_id: str = Form(""), secret: str = Form(""),
                       app_url: str = Form(""), csrf: str = Form(""), user: User = Depends(admin_user),
                       db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    app_id, app_url = app_id.strip(), app_url.strip().rstrip("/")
    if app_url and not re.fullmatch(r"https?://[^\s/?#]+(/[^\s?#]*)?", app_url):
        return back_to_admin("gitlab", error="The app address must look like https://securefix.internal.")
    has_secret = bool(secret.strip() or gitlab_oauth.oauth_config(db)["secret"])
    if enabled and not (app_id and has_secret):
        return back_to_admin("gitlab", error="Enter the Application ID and secret from GitLab to turn GitLab sign-in on.")
    gitlab_oauth.save_oauth_config(db, bool(enabled), app_id, app_url, secret.strip() or None)
    log.info("%s changed the GitLab sign-in settings (enabled=%s)", user.username, bool(enabled))
    state = "on" if enabled else "off"
    return back_to_admin("gitlab", saved=f"GitLab sign-in settings saved. GitLab sign-in is {state}.")


@app.get("/api/admin/gitlab/groups")
def api_admin_groups(search: str = "", user: User = Depends(admin_user)):
    """GitLab groups to pick the security team from, as the admin's own GitLab token sees them."""
    with gitlab_for(user) as gl:
        return [{"id": g["id"], "path": g["full_path"], "name": g.get("full_name") or g["full_path"]}
                for g in gl.groups(search.strip())]


@app.get("/api/admin/gitlab/groups/{gid}/members")
def api_admin_group_members(gid: int, user: User = Depends(admin_user)):
    with gitlab_for(user) as gl:
        return sorted(({"id": m["id"], "username": m["username"], "name": m.get("name") or m["username"]}
                       for m in gl.group_members(gid)), key=lambda m: m["name"].lower())


@app.post("/admin/security-team")
async def save_security_team(request: Request, user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Saves the ticked members of a GitLab group as the security team. The members are read from GitLab again, so
    only real members of that group are kept, with their current names."""
    form = await request.form()
    check_csrf(request, str(form.get("csrf", "")))
    group_id, group_path = str(form.get("group_id", "")).strip(), str(form.get("group_path", "")).strip()
    picked = {int(v) for v in form.getlist("member") if str(v).isdigit()}
    if not picked:
        security_team.save_team(db, "", None, [])
        log.info("%s cleared the security team", user.username)
        return back_to_admin("security-team", saved="Security team cleared. New issues are assigned to the person posting.")
    if not group_id.isdigit():
        return back_to_admin("security-team", error="Pick a GitLab group first.")
    try:
        with gitlab_for(user) as gl:
            members = [m for m in gl.group_members(int(group_id)) if m["id"] in picked]
    except GitLabError as exc:
        return back_to_admin("security-team", error=f"Couldn't read the group's members from GitLab: {exc}")
    except HTTPException as exc:  # no GitLab token saved
        return back_to_admin("security-team", error=exc.detail)
    if not members:
        return back_to_admin("security-team", error="None of the ticked people are members of that group.")
    security_team.save_team(db, group_path, int(group_id), members)
    log.info("%s set the security team to %s from %s", user.username,
             ", ".join(m["username"] for m in members), group_path)
    n = len(members)
    return back_to_admin("security-team", saved=f"Security team saved: {n} {'person' if n == 1 else 'people'}.")


@app.post("/admin/project-admins")
async def save_project_admins(request: Request, user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Saves the ticked members of a GitLab group as project admins, with the email each is notified at. As for the
    security team, the members are read from GitLab again so only real members are kept."""
    form = await request.form()
    check_csrf(request, str(form.get("csrf", "")))
    group_id, group_path = str(form.get("group_id", "")).strip(), str(form.get("group_path", "")).strip()
    picked = {int(v) for v in form.getlist("member") if str(v).isdigit()}
    if not picked:
        project_admins.save_team(db, "", None, [])
        log.info("%s cleared the project admins", user.username)
        return back_to_admin("project-admins", saved="Project admins cleared. No one can approve project requests "
                                                     "and new requests can't be made until you pick some.")
    if not group_id.isdigit():
        return back_to_admin("project-admins", error="Pick a GitLab group first.")
    try:
        with gitlab_for(user) as gl:
            members = [m for m in gl.group_members(int(group_id)) if m["id"] in picked]
            members = project_admins.resolve_emails(db, gl, [
                {"id": m["id"], "username": m["username"], "name": m.get("name") or m["username"]} for m in members])
    except GitLabError as exc:
        return back_to_admin("project-admins", error=f"Couldn't read the group's members from GitLab: {exc}")
    except HTTPException as exc:  # no GitLab token saved
        return back_to_admin("project-admins", error=exc.detail)
    if not members:
        return back_to_admin("project-admins", error="None of the ticked people are members of that group.")
    project_admins.save_team(db, group_path, int(group_id), members)
    log.info("%s set the project admins to %s from %s", user.username,
             ", ".join(m["username"] for m in members), group_path)
    n = len(members)
    saved = f"Project admins saved: {n} {'person' if n == 1 else 'people'}."
    missing = [m["username"] for m in members if not m["email"]]
    if missing:
        saved += (" No email address was found for " + ", ".join(f"@{u}" for u in missing)
                  + "; they can still approve here but won't be emailed.")
    return back_to_admin("project-admins", saved=saved)


EMAIL_RE = r"[^@\s<>\"]+@[^@\s<>\"]+\.[^@\s<>\"]+"


@app.post("/admin/email")
def save_email(request: Request, host: str = Form(""), port: str = Form("587"), security: str = Form("starttls"),
               username: str = Form(""), password: str = Form(""), clear_password: str = Form(""),
               from_addr: str = Form(""), app_url: str = Form(""), csrf: str = Form(""),
               user: User = Depends(admin_user), db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    values = {"host": host.strip(), "port": port.strip(), "security": security, "username": username.strip(),
              "from_addr": from_addr.strip(), "app_url": app_url.strip().rstrip("/")}
    if values["host"] and not re.fullmatch(r"[A-Za-z0-9.\-\[\]:]+", values["host"]):
        return back_to_admin("email", error="Enter the mail server's host name or IP address, e.g. smtp.corp.example.com.")
    if not values["port"].isdigit() or not 1 <= int(values["port"]) <= 65535:
        return back_to_admin("email", error="Use a port between 1 and 65535 (usually 587 for StartTLS, 465 for SSL, 25 for none).")
    if security not in mailer.SECURITY:
        return back_to_admin("email", error="Pick how the connection is secured.")
    if values["from_addr"] and not re.fullmatch(EMAIL_RE, values["from_addr"]):
        return back_to_admin("email", error="The From address must be an email address, e.g. securefix@corp.example.com.")
    if values["host"] and not values["from_addr"]:
        return back_to_admin("email", error="Enter the From address emails are sent from.")
    if values["app_url"] and not re.fullmatch(r"https?://[^\s/?#]+(/[^\s?#]*)?", values["app_url"]):
        return back_to_admin("email", error="The app address must look like https://securefix.internal.")
    mailer.save_smtp_config(db, values, "" if clear_password else (password or None))
    log.info("%s changed the email settings (%s:%s, %s)", user.username, values["host"], values["port"], security)
    return back_to_admin("email", saved="Email settings saved." + ("" if values["host"] else " Email is off: no server is set."))


@app.post("/admin/email/test")
def test_email(request: Request, to: str = Form(""), csrf: str = Form(""), user: User = Depends(admin_user),
               db: Session = Depends(get_db)):
    """Sends a test email with the saved settings, so save first."""
    check_csrf(request, csrf)
    to = to.strip() or (user.email or "")
    if not re.fullmatch(EMAIL_RE, to):
        return back_to_admin("email", error="Enter the address to send the test email to.")
    try:
        mailer.send_now(db, [to], *preq.email_test(user.display_name or user.username))
    except mailer.MailError as exc:
        return back_to_admin("email", error=f"Test failed. {exc}")
    return back_to_admin("email", saved=f"Test email sent to {to}. Check that it arrived.")


@app.post("/admin/ldap/test")
def test_ldap(request: Request, lookup: str = Form(""), csrf: str = Form(""), user: User = Depends(admin_user),
              db: Session = Depends(get_db)):
    """Tests the saved settings, so save first."""
    check_csrf(request, csrf)
    cfg = ldap_auth.ldap_config(db)
    if not cfg["server_url"]:
        return back_to_admin("windows", error="Save a server URL first.")
    try:
        return back_to_admin("windows", saved="Test passed. " + ldap_auth.test_connection(cfg, lookup.strip()))
    except ldap_auth.LDAPAuthError as exc:
        return back_to_admin("windows", error=f"Test failed. {exc} Details are in the web container's log.")


@app.post("/admin/users")
def create_user(request: Request, username: str = Form(...), password: str = Form(...), csrf: str = Form(""),
                user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Local accounts. Windows users don't need one: their profile is created when they first sign in."""
    check_csrf(request, csrf)
    username = username.strip().lower()
    if not re.fullmatch(USERNAME_RE, username):
        return back_to_admin("users", error="Use 3–80 letters, digits, dots, dashes or underscores for the username.")
    if len(password) < 12:
        return back_to_admin("users", error="Use a temporary password of at least 12 characters.")
    if db.scalar(select(User).where(User.username == username)):
        return back_to_admin("users", error=f"The username {username} is taken.")
    db.add(User(username=username, password_hash=hash_password(password)))
    db.commit()
    return back_to_admin("users", saved=f"Added {username}. Give them the temporary password; they can change it in Settings.")


@app.post("/admin/users/{uid}/toggle-admin")
def toggle_admin(uid: int, request: Request, csrf: str = Form(""), user: User = Depends(admin_user),
                 db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    target = db.get(User, uid)
    if target and target.id != user.id:
        target.is_admin = not target.is_admin
        db.commit()
        return back_to_admin("users", saved=f"{target.username} is now {'an administrator' if target.is_admin else 'a user'}.")
    return back_to_admin("users")


@app.post("/admin/users/{uid}/delete")
def delete_user(uid: int, request: Request, csrf: str = Form(""), user: User = Depends(admin_user),
                db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    target = db.get(User, uid)
    if target and target.id != user.id:
        name = target.username
        target.gitlab_token_enc = target.gitlab_refresh_enc = target.gitlab_user_id = None
        target.password_hash = "disabled"
        target.username = f"deleted-{target.id}-{target.username}"[:80]
        db.commit()
        return back_to_admin("users", saved=f"Deleted {name}. Their analyses stay in the history.")
    return back_to_admin("users")


@app.post("/admin/projects")
def save_project_config(request: Request, project_id: int = Form(...), build_cmd: str = Form(""),
                        test_cmd: str = Form(""), rescan_cmd: str = Form(""), csrf: str = Form(""),
                        user: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Validation commands run on the server, so only administrators can set them."""
    check_csrf(request, csrf)
    cfg = db.scalar(select(ProjectConfig).where(ProjectConfig.gitlab_project_id == project_id))
    if not cfg:
        cfg = ProjectConfig(gitlab_project_id=project_id)
        db.add(cfg)
    cfg.build_cmd, cfg.test_cmd, cfg.rescan_cmd, cfg.updated_by = build_cmd, test_cmd, rescan_cmd, user.id
    db.commit()
    # No page sets these any more (the section was removed); commands saved earlier still validate fixes.
    return back_to_admin("model", saved=f"Saved the validation commands for project {project_id}.")


# ------------------------------------------------------------------ project requests
def _app_link(db: Session, request: Request, path: str) -> str:
    """An absolute link to this app for emails: the address set on the Admin › Email page, else VT_PUBLIC_URL,
    else the GitLab sign-in app address, else the address of the current request."""
    base = (mailer.smtp_config(db)["app_url"] or settings.public_url or gitlab_oauth.oauth_config(db).get("app_url")
            or str(request.base_url))
    return base.rstrip("/") + path


def _request_links(db: Session, request: Request, rid: int) -> dict:
    return preq.request_links(_app_link(db, request, ""), rid)


def _duplicate(gl: GitLabClient, db: Session, group_id: int, group_path: str, name: str, path: str,
               exclude_id: int | None = None, waiting_too: bool = False) -> str | None:
    """Why the project can't be created because the name or address is taken: in GitLab (project or sub-group, any
    case), or by another request here that created it (or, when requesting, still waits for a decision)."""
    states = ["created", *(["pending", "creating", "failed"] if waiting_too else [])]
    q = select(ProjectRequest).where(ProjectRequest.group_id == group_id, ProjectRequest.path == path,
                                     ProjectRequest.status.in_(states))
    if exclude_id:
        q = q.where(ProjectRequest.id != exclude_id)
    if other := db.scalars(q).first():
        verb = "created" if other.status == "created" else "requested"
        return f"{group_path}/{path} was already {verb} (request #{other.id}, by {other.requester.username})."
    return gl.path_taken(group_id, group_path, name, path)


def _back_to_request(rid: int, saved: str = "", error: str = "") -> RedirectResponse:
    q = urlencode({k: v for k, v in (("saved", saved), ("error", error)) if v})
    return RedirectResponse(f"/projects/requests/{rid}" + (f"?{q}" if q else ""), status_code=303)


def _request_for(rid: int, user: User, db: Session) -> ProjectRequest:
    """The request, if the user may see it: their own, or any for project admins and administrators."""
    req = db.get(ProjectRequest, rid)
    if not req or not (req.requester_id == user.id or user.is_admin or project_admins.is_project_admin(db, user)):
        raise HTTPException(404, "That project request doesn't exist.")
    return req


def _new_request_page(request: Request, user: User, db: Session, error: str = "", form: dict | None = None):
    return render(request, "project_new.html", user, error=error, form=form or {},
                  has_token=bool(user.gitlab_token_enc), team_size=len(project_admins.team(db)["members"]))


@app.get("/projects/new", response_class=HTMLResponse)
def project_new_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    return _new_request_page(request, user, db)


@app.get("/api/project-requests/groups")
def api_request_groups(search: str = "", user: User = Depends(current_user)):
    """Groups and sub-groups where the user is at least Developer, as their own GitLab token sees them."""
    with gitlab_for(user) as gl:
        return [{"id": g["id"], "path": g["full_path"], "name": g.get("full_name") or g["full_path"]}
                for g in gl.groups_for_projects(search.strip())]


@app.post("/projects/new")
def create_project_request(request: Request, group_id: str = Form(""), name: str = Form(""),
                           description: str = Form(""), csrf: str = Form(""), user: User = Depends(current_user),
                           db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    name, description = " ".join(name.split()), description.strip()[:2000]
    form = {"group_id": group_id, "name": name, "description": description}

    def fail(message: str):
        return _new_request_page(request, user, db, message, form)

    if not user.gitlab_token_enc:
        return fail("Add your GitLab token in Settings first.")
    if not project_admins.team(db)["members"]:
        return fail("No project admins are set, so no one could approve the request. Ask an administrator.")
    if not group_id.strip().isdigit():
        return fail("Pick the group or sub-group the project goes in.")
    if error := preq.check_name(name):
        return fail(error)
    if not description:
        return fail("Describe what the project is for; the project admins see it.")
    path = preq.slugify(name)
    try:
        with gitlab_for(user) as gl:
            group = gl.group(int(group_id))  # the path comes from GitLab, not the form
            form["group_path"] = group["full_path"]
            taken = _duplicate(gl, db, group["id"], group["full_path"], name, path, waiting_too=True)
    except GitLabError as exc:
        return fail(f"Couldn't check the group in GitLab: {exc}")
    full_path = f"{group['full_path']}/{path}"
    if taken:
        return fail(f"{taken} Pick another name.")
    req = ProjectRequest(requester_id=user.id, group_id=group["id"], group_path=group["full_path"], name=name,
                         path=path, description=description)
    db.add(req)
    db.commit()
    sent = mailer.send(db, project_admins.emails(db), *preq.email_new_request(req, _request_links(db, request, req.id)),
                       reply_to=user.email or "")
    log.info("%s requested project %s (request %s)", user.username, full_path, req.id)
    return _back_to_request(req.id, saved="Request sent. " + (
        "The project admins were emailed; you'll get an email when it's decided." if sent else
        "Email isn't set up, so tell a project admin about it. The steps to push your code appear here once the "
        "project is created."))


@app.get("/projects/requests", response_class=HTMLResponse)
def project_requests_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                          scope: str = ""):
    """mine: the user's requests. waiting: requests to decide (project admins). all: every request."""
    approver = project_admins.is_project_admin(db, user)
    if scope not in ("mine", "waiting", "all") or (scope != "mine" and not (approver or user.is_admin)):
        scope = "mine"
    q = select(ProjectRequest).order_by(ProjectRequest.id.desc()).limit(200)
    if scope == "mine":
        q = q.where(ProjectRequest.requester_id == user.id)
    elif scope == "waiting":
        q = q.where(ProjectRequest.status.in_(["pending", "creating", "failed"]))
    return render(request, "project_requests.html", user, requests=db.scalars(q).all(), scope=scope,
                  approver=approver, statuses=preq.STATUSES)


@app.get("/projects/requests/{rid}", response_class=HTMLResponse)
def project_request_page(rid: int, request: Request, user: User = Depends(current_user),
                         db: Session = Depends(get_db), saved: str = "", error: str = "", decide: str = ""):
    """decide=approve|reject: opened from the Approve or Reject link in an email. The page shows the decision ready
    to confirm; a link alone never decides (mail scanners open every link in an email)."""
    req = _request_for(rid, user, db)
    approver = project_admins.is_project_admin(db, user)
    created = req.status == "created"
    can_decide = approver and req.status in ("pending", "failed")
    decide = decide if decide in ("approve", "reject") and approver else ""
    if decide and not can_decide and not (saved or error):
        by = f" by {req.decider.display_name or req.decider.username}" if req.decider else ""
        error = f"This request is already {preq.STATUSES[req.status].lower()}{by}, so there is nothing to decide."
    duplicate = None
    if can_decide and user.gitlab_token_enc:
        try:  # checked again when approving; this only warns early
            with gitlab_for(user) as gl:
                duplicate = _duplicate(gl, db, req.group_id, req.group_path, req.name, req.path, exclude_id=req.id)
        except (GitLabError, HTTPException) as exc:
            log.info("Couldn't check %s for duplicates: %s", req.full_path, getattr(exc, "detail", exc))
    return render(request, "project_request.html", user, req=req, statuses=preq.STATUSES, saved=saved, error=error,
                  can_decide=can_decide, decide=decide if can_decide else "", duplicate=duplicate,
                  can_cancel=req.requester_id == user.id and req.status == "pending",
                  steps=preq.push_steps(req) if created else [],
                  mr_url=preq.merge_request_url(req) if created else "",
                  protected_note=preq.PROTECTED_NOTE, feature=preq.FEATURE_BRANCH)


def _approver(user: User, db: Session):
    if not project_admins.is_project_admin(db, user):
        raise HTTPException(403, "Only project admins can approve or reject project requests.")


@app.post("/projects/requests/{rid}/approve")
def approve_project_request(rid: int, request: Request, csrf: str = Form(""), user: User = Depends(current_user),
                            db: Session = Depends(get_db)):
    """Creates the project with the approver's GitLab token, so GitLab checks they may create projects in the group.
    The row lock and the `creating` state stop two approvers from both creating it."""
    check_csrf(request, csrf)
    _approver(user, db)
    _request_for(rid, user, db)
    req = db.get(ProjectRequest, rid, with_for_update=True, populate_existing=True)
    if req.status not in ("pending", "failed"):
        return _back_to_request(rid, error=f"This request is already {preq.STATUSES[req.status].lower()}.")
    if not user.gitlab_token_enc:
        return _back_to_request(rid, error="Add your GitLab token in Settings first; the project is created with it.")
    try:  # before anything changes: a taken name or address leaves the request as it is, to be rejected
        with gitlab_for(user) as gl:
            taken = _duplicate(gl, db, req.group_id, req.group_path, req.name, req.path, exclude_id=req.id)
    except (GitLabError, HTTPException) as exc:
        db.rollback()
        return _back_to_request(rid, error="Couldn't check GitLab for an existing project: "
                                           f"{getattr(exc, 'detail', None) or exc}")
    if taken:
        db.rollback()
        log.info("%s tried to approve request %s, but: %s", user.username, rid, taken)
        return _back_to_request(rid, error=f"Not created: {taken} Reject the request with remarks so the requester "
                                           "can ask again with another name.")
    req.status, req.decided_by, req.decided_at, req.reason = "creating", user.id, utcnow(), ""
    db.commit()
    try:
        with gitlab_for(user) as gl:
            project = gl.create_project(req.group_id, req.name, req.path, req.description)
    except (GitLabError, HTTPException) as exc:
        reason = str(getattr(exc, "detail", None) or exc)
        if getattr(exc, "status", None) == 403:
            reason += f" Creating a project in {req.group_path} needs the Maintainer or Owner role there."
        req.status, req.reason = "failed", reason
        db.commit()
        log.warning("%s couldn't create project %s (request %s): %s", user.username, req.full_path, rid, reason)
        mailer.send(db, project_admins.emails(db), *preq.email_failed(req, _request_links(db, request, rid)))
        return _back_to_request(rid, error=f"GitLab didn't create the project: {reason}")
    req.status, req.gitlab_project_id = "created", project["id"]
    req.web_url = project.get("web_url") or ""
    req.http_url = project.get("http_url_to_repo") or ""
    req.ssh_url = project.get("ssh_url_to_repo") or ""
    db.commit()
    log.info("%s approved request %s and created project %s (id %s)", user.username, rid, req.full_path, project["id"])
    sent = mailer.send(db, [req.requester.email or ""], *preq.email_created(req, _request_links(db, request, rid)))
    who = req.requester.username
    return _back_to_request(rid, saved=f"Project {req.full_path} created. " + (
        f"{who} was emailed the steps to push their code." if sent else
        f"{who} couldn't be emailed (email isn't set up or they have no address); send them this page."))


@app.post("/projects/requests/{rid}/reject")
def reject_project_request(rid: int, request: Request, reason: str = Form(""), csrf: str = Form(""),
                           user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    _approver(user, db)
    _request_for(rid, user, db)
    req = db.get(ProjectRequest, rid, with_for_update=True, populate_existing=True)
    reason = reason.strip()[:2000]
    if not reason:
        return _back_to_request(rid, error="Add remarks saying why the request is rejected; they are sent to the "
                                           "requester.")
    if req.status not in ("pending", "failed"):
        return _back_to_request(rid, error=f"This request is already {preq.STATUSES[req.status].lower()}.")
    req.status, req.decided_by, req.decided_at, req.reason = "rejected", user.id, utcnow(), reason
    db.commit()
    log.info("%s rejected project request %s (%s)", user.username, rid, req.full_path)
    sent = mailer.send(db, [req.requester.email or ""], *preq.email_rejected(req, _request_links(db, request, rid)))
    return _back_to_request(rid, saved="Request rejected." + (f" {req.requester.username} was emailed." if sent else ""))


@app.post("/projects/requests/{rid}/cancel")
def cancel_project_request(rid: int, request: Request, csrf: str = Form(""), user: User = Depends(current_user),
                           db: Session = Depends(get_db)):
    check_csrf(request, csrf)
    req = _request_for(rid, user, db)
    if req.requester_id != user.id:
        raise HTTPException(403, "Only the person who made the request can cancel it.")
    if req.status != "pending":
        return _back_to_request(rid, error=f"This request is already {preq.STATUSES[req.status].lower()}.")
    req.status = "cancelled"
    db.commit()
    return _back_to_request(rid, saved="Request cancelled.")


# ------------------------------------------------------------------ pages
@app.get("/", response_class=HTMLResponse)
def home_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    mine = AnalysisJob.user_id == user.id
    # each vulnerability once, from its latest analysis, as on the Findings page the Real and Review cards open
    latest = findings_view.latest(db, mine)
    c = findings_view.counts(latest, findings_view.handled(db, latest))
    stats = {"jobs": db.scalar(select(func.count(AnalysisJob.id)).where(mine)) or 0,
             "real": c["true_positive"]["all"], "real_todo": c["true_positive"]["todo"],
             "review": c["needs_review"]["all"], "review_todo": c["needs_review"]["todo"],
             "fp": c["false_positive"]["all"]}
    recent = db.scalars(select(AnalysisJob).where(mine).order_by(AnalysisJob.id.desc()).limit(8)).all()
    active = db.scalar(select(func.count(AnalysisJob.id)).where(AnalysisJob.status.in_(["queued", "running"]))) or 0
    return render(request, "home.html", user, stats=stats, recent=recent, active=active,
                  gitlab_signin=gitlab_oauth.is_enabled(db))


@app.get("/analyze", response_class=HTMLResponse)
def analyze_page(request: Request, user: User = Depends(current_user)):
    if not user.gitlab_token_enc:
        return back_to_settings(error="Add your GitLab token to start.")
    return render(request, "analyze.html", user, severities=SEVERITIES, default_severities=DEFAULT_SEVERITIES,
                  default_thinking="on" if llm_config()["thinking"] else "off")


@app.get("/history", response_class=HTMLResponse)
def history_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                 scope: str = "mine", all: int = 0, project: str = "", page: int = 1):
    """mine: analyses the user started. shared: other users' analyses of projects where the user is at least
    Developer in GitLab (read-only). all: every analysis (administrators). project filters by project path (any part
    of it); the list is shown HISTORY_PAGE at a time."""
    if all:
        scope = "all"
    if scope not in ("mine", "shared", "all") or (scope == "all" and not user.is_admin):
        scope = "mine"
    project = project.strip()[:200]
    q = select(AnalysisJob)
    if scope == "mine":
        q = q.where(AnalysisJob.user_id == user.id)
    elif scope == "shared":
        q = q.where(AnalysisJob.user_id != user.id)
    projects = sorted(db.scalars(q.with_only_columns(AnalysisJob.project_path).distinct()).all())
    if project:
        escaped = project.replace("\\", "\\\\").replace("%", r"\%").replace("_", r"\_")
        q = q.where(AnalysisJob.project_path.ilike(f"%{escaped}%", escape="\\"))
    q = q.order_by(AnalysisJob.id.desc())
    shared_error, page = "", max(1, page)
    if scope == "shared" and not user.gitlab_token_enc:
        jobs, total, shared_error, projects = [], 0, "token", []
    elif scope == "shared":
        others = db.scalars(q.limit(HISTORY_SHARED_MAX)).all()
        with gitlab_for(user) as gl:  # one GitLab check per project, cached
            allowed = {pid for pid in {j.project_id for j in others} if _can_view_project(user, pid, gl)}
        visible = [j for j in others if j.project_id in allowed]
        projects = sorted({j.project_path for j in visible}) if not project else projects
        total = len(visible)
        page = min(page, max(1, -(-total // HISTORY_PAGE)))
        jobs = visible[(page - 1) * HISTORY_PAGE:page * HISTORY_PAGE]
    else:
        total = db.scalar(select(func.count()).select_from(q.order_by(None).subquery())) or 0
        page = min(page, max(1, -(-total // HISTORY_PAGE)))
        jobs = db.scalars(q.offset((page - 1) * HISTORY_PAGE).limit(HISTORY_PAGE)).all()
    counts = {}
    for job_id, verdict, n in db.execute(select(Finding.job_id, Finding.verdict, func.count())
                                         .where(Finding.job_id.in_([j.id for j in jobs]))
                                         .group_by(Finding.job_id, Finding.verdict)):
        counts.setdefault(job_id, {})[verdict or "other"] = n
    pages = max(1, -(-total // HISTORY_PAGE))

    def link(n):
        return "/history?" + urlencode({k: v for k, v in (("scope", scope if scope != "mine" else ""),
                                                           ("project", project), ("page", n if n > 1 else "")) if v})
    return render(request, "history.html", user, jobs=jobs, counts=counts, scope=scope, shared_error=shared_error,
                  project=project, projects=projects, page=page, pages=pages, total=total,
                  first=(page - 1) * HISTORY_PAGE + 1, prev_link=link(page - 1) if page > 1 else "",
                  next_link=link(page + 1) if page < pages else "")


@app.get("/findings", response_class=HTMLResponse)
def findings_page(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
                  verdict: str = "true_positive", state: str = "todo", scope: str = "mine", project: str = "",
                  page: int = 1):
    """Real vulnerabilities or Needs review findings across projects: each vulnerability once, from its latest
    analysis in the scope (mine, shared or all, as on History), To do (nothing done in GitLab yet), Handled or All."""
    if verdict not in ("true_positive", "needs_review"):
        verdict = "true_positive"
    if state not in ("todo", "handled", "all"):
        state = "todo"
    if scope not in ("mine", "shared", "all") or (scope == "all" and not user.is_admin):
        scope = "mine"
    project = project.strip()[:200]
    where = {"mine": AnalysisJob.user_id == user.id, "shared": AnalysisJob.user_id != user.id,
             "all": AnalysisJob.id.is_not(None)}[scope]
    shared_error = ""
    if scope == "shared" and not user.gitlab_token_enc:
        latest, shared_error = [], "token"
    else:
        latest = findings_view.latest(db, where)
        if scope == "shared" and latest:
            with gitlab_for(user) as gl:  # one GitLab check per project, cached
                allowed = {pid for pid in {f.job.project_id for f in latest} if _can_view_project(user, pid, gl)}
            latest = [f for f in latest if f.job.project_id in allowed]
    projects = sorted({f.job.project_path for f in latest})
    if project:
        latest = [f for f in latest if project.lower() in f.job.project_path.lower()]
    done = findings_view.handled(db, latest)
    counts = findings_view.counts(latest, done)
    shown = sorted((f for f in latest if f.verdict == verdict and (
        state == "all" or ((f.job.project_id, f.uuid) in done) == (state == "handled"))), key=findings_view.sort_key)
    total = len(shown)
    pages = max(1, -(-total // HISTORY_PAGE))
    page = min(max(1, page), pages)
    rows = shown[(page - 1) * HISTORY_PAGE:page * HISTORY_PAGE]

    def link(**change):
        params = {"verdict": verdict, "state": state, "scope": scope, "project": project, "page": 1, **change}
        defaults = {"verdict": "true_positive", "state": "todo", "scope": "mine", "project": "", "page": 1}
        return "/findings" + ("?" + q if (q := urlencode({k: v for k, v in params.items() if v != defaults[k]})) else "")
    here = link(page=page)
    return render(request, "findings.html", user, rows=rows, done=done, counts=counts, verdict=verdict, state=state,
                  scope=scope, project=project, projects=projects, shared_error=shared_error, page=page, pages=pages,
                  total=total, first=(page - 1) * HISTORY_PAGE + 1, link=link, here=here,
                  prev_link=link(page=page - 1) if page > 1 else "", next_link=link(page=page + 1) if page < pages else "")


HISTORY_PAGE = 25  # analyses per History page
HISTORY_SHARED_MAX = 1000  # other users' analyses checked against GitLab for Shared with me


@app.get("/jobs/{job_id}", response_class=HTMLResponse)
def job_page(job_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db),
             back: str = ""):
    job = _job_for(job_id, user, db)
    # opened from the Findings page: a link back to the same list (only that page, never another site)
    back = back if re.fullmatch(r"/findings(\?[\w=&%.+-]*)?", back) else ""
    return render(request, "job.html", user, job=job, can_act=job.user_id == user.id,
                  team_size=len(security_team.team(db)["members"]), back=back)


@app.get("/jobs/{job_id}/report.xlsx")
def job_report(job_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """The analysis as an Excel workbook: a summary and one row per finding with its GitLab links."""
    job = _job_for(job_id, user, db)
    return Response(report.build_report(job, settings.gitlab_url, user.username), media_type=report.MIME,
                    headers={"Content-Disposition": f'attachment; filename="{report.filename(job)}"',
                             "Cache-Control": "no-store"})


@app.get("/healthz", include_in_schema=False)
def healthz(db: Session = Depends(get_db)):
    """Liveness for Docker: the app is up and its database answers."""
    db.execute(select(1))
    return {"ok": True}


# ------------------------------------------------------------------ API: picker
@app.get("/api/health")
def health(user: User = Depends(current_user)):
    llm = LLMClient()
    try:
        llm_state = llm.health()
    finally:
        llm.close()
    if not user.is_admin:  # model names and server details are for the Admin page
        llm_state = {"ok": llm_state["ok"], "detail": "" if llm_state["ok"] else "The local model isn't available. Tell an administrator."}
    gl_state = {"ok": False, "detail": "No token in Settings."}
    if user.gitlab_token_enc:
        try:
            with gitlab_for(user) as gl:
                gl_state = {"ok": True, "detail": f"Signed in as {gl.current_user()['username']}"}
        except (GitLabError, HTTPException) as exc:
            gl_state = {"ok": False, "detail": getattr(exc, "detail", str(exc))}
    return {"llm": llm_state, "gitlab": gl_state}


@app.get("/api/projects")
def api_projects(search: str = "", user: User = Depends(current_user)):
    with gitlab_for(user) as gl:
        return [{"id": p["id"], "path": p["path_with_namespace"], "name": p["name_with_namespace"],
                 "group": (p.get("namespace") or {}).get("full_path") or p["path_with_namespace"].rsplit("/", 1)[0],
                 "default_branch": p.get("default_branch"), "web_url": p.get("web_url")}
                for p in gl.projects(search)]


@app.get("/api/projects/{pid}/branches")
def api_branches(pid: int, search: str = "", user: User = Depends(current_user)):
    with gitlab_for(user) as gl:
        return [{"name": b["name"], "default": b.get("default"), "sha": b["commit"]["id"],
                 "committed_date": b["commit"].get("committed_date")} for b in gl.branches(pid, search)]


@app.get("/api/projects/{pid}/commits")
def api_commits(pid: int, ref: str, page: int = 1, user: User = Depends(current_user),
                db: Session = Depends(get_db)):
    with gitlab_for(user) as gl:
        commits = gl.commits(pid, ref, page)
    shas = [c["id"] for c in commits]
    latest, others_visible = {}, None
    for job in db.scalars(select(AnalysisJob).where(AnalysisJob.project_id == pid, AnalysisJob.sha.in_(shas))
                          .order_by(AnalysisJob.id)):
        if job.user_id != user.id and not user.is_admin:  # other users' analyses: only for Developer or higher
            if others_visible is None:
                others_visible = _can_view_project(user, pid)
            if not others_visible:
                continue
        latest[job.sha] = {"id": job.id, "status": job.status, "by": job.user.username}
    return [{"sha": c["id"], "short": c["short_id"], "title": c["title"], "author": c["author_name"],
             "date": c["committed_date"], "web_url": c.get("web_url"), "job": latest.get(c["id"])} for c in commits]


@app.get("/api/projects/{pid}/commits/{sha}/scan")
def api_scan(pid: int, sha: str, path: str, detail: int = 0, user: User = Depends(current_user)):
    """SAST scan state of a commit; detail=1 adds the findings per severity (the selected commit only)."""
    with gitlab_for(user) as gl:
        scan = gl.scan_status(pid, sha)
        if scan["state"] == "finished" and scan.get("pipeline_iid"):
            scan["finding_count"] = gl.sast_finding_count(path, scan["pipeline_iid"])
            if detail:
                scan["severity_counts"] = gl.sast_severity_counts(path, scan["pipeline_iid"])
        return scan


# ------------------------------------------------------------------ API: jobs
class JobIn(BaseModel):
    project_id: int
    project_path: str
    branch: str
    sha: str
    severities: list[str] = DEFAULT_SEVERITIES
    thinking: str | None = None  # on|off; None: the default on the Admin page
    compare: bool = False  # a thinking on/off comparison: don't copy results made in the other mode


class RerunIn(BaseModel):
    thinking: str | None = None


class AnalyzeFindingsIn(BaseModel):
    finding_ids: list[int] = Field(min_length=1, max_length=5000)


DEVELOPER = 30  # GitLab shows a project's vulnerabilities from this role up, so other users' analyses do too
ACCESS_TTL = 300
_access: dict[tuple[int, int], tuple[bool, float]] = {}  # (user id, project id) -> (Developer or higher, expiry)


def _forget_access(user_id: int):
    for key in [k for k in _access if k[0] == user_id]:
        _access.pop(key, None)


def _can_view_project(user: User, project_id: int, gl: GitLabClient | None = None) -> bool:
    """Whether the user is at least Developer on the project in GitLab (cached for a few minutes)."""
    key, now = (user.id, project_id), time.monotonic()
    hit = _access.get(key)
    if hit and hit[1] > now:
        return hit[0]
    try:
        if gl:
            ok = GitLabClient.access_level(gl.project(project_id)) >= DEVELOPER
        else:
            with gitlab_for(user) as own:
                ok = GitLabClient.access_level(own.project(project_id)) >= DEVELOPER
    except GitLabError:
        ok = False
    _access[key] = (ok, now + ACCESS_TTL)
    return ok


def _job_for(job_id: int, user: User, db: Session, act: bool = False) -> AnalysisJob:
    """The analysis, if the user may see it: their own, any for administrators, and other users' analyses of projects
    where they are at least Developer. Only the user who started an analysis can act on it (act=True)."""
    job = db.get(AnalysisJob, job_id)
    if not job:
        raise HTTPException(404, "That analysis doesn't exist.")
    if job.user_id == user.id:
        return job
    if not user.is_admin and not _can_view_project(user, job.project_id):
        raise HTTPException(404, "That analysis doesn't exist.")
    if act:
        raise HTTPException(403, f"Only {job.user.username} can act on this analysis. "
                                 "You can view it and download the report.")
    return job


@app.post("/api/jobs")
def create_job(body: JobIn, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request)
    if not re.fullmatch(r"[0-9a-f]{7,64}", body.sha):
        raise HTTPException(400, "That isn't a commit SHA.")
    picked = {s.strip().lower() for s in body.severities}
    if not picked:
        raise HTTPException(400, "Pick at least one severity.")
    if picked - set(SEVERITIES):
        raise HTTPException(400, f"Unknown severity: {', '.join(sorted(picked - set(SEVERITIES)))}.")
    severities = [s for s in SEVERITIES if s in picked]
    if body.thinking not in (None, "on", "off"):
        raise HTTPException(400, "Thinking must be on or off.")
    cfg = llm_config(db)
    thinking = body.thinking or ("on" if cfg["thinking"] else "off")
    budget = cfg["context_budget"]  # the Admin value when the analysis starts, so Run again picks up a change
    with gitlab_for(user) as gl:
        project = gl.project(body.project_id)  # also checks the user can see it
        scan = gl.scan_status(body.project_id, body.sha)
    if scan["state"] != "finished":
        raise HTTPException(409, f"Pick a commit whose SAST scan has finished ({scan['label']}).")
    running = db.scalar(select(AnalysisJob).where(AnalysisJob.project_id == body.project_id,
                                                  AnalysisJob.sha == body.sha,
                                                  func.coalesce(AnalysisJob.thinking, "on") == thinking,
                                                  func.coalesce(AnalysisJob.context_budget,
                                                                settings.context_token_budget) == budget,
                                                  AnalysisJob.status.in_(["queued", "running"])))
    if running:
        return {"id": running.id, "existing": True}
    job = AnalysisJob(user_id=user.id, project_id=body.project_id, project_path=project["path_with_namespace"],
                      branch=body.branch, sha=body.sha, default_branch=project.get("default_branch") or "",
                      severities=severities, thinking=thinking, context_budget=budget, compare=body.compare or None,
                      progress="Waiting for a free worker")
    db.add(job)
    db.commit()
    return {"id": job.id, "existing": False}


def finding_json(f: Finding, job: AnalysisJob, issues: dict | None = None) -> dict:
    out = {k: getattr(f, k) for k in (
        "id", "uuid", "vulnerability_gid", "title", "severity", "scanner", "identifiers", "cwe", "file",
        "start_line", "end_line", "description", "code_flows", "status", "verdict", "confidence", "votes",
        "reasoning", "evidence", "fix", "diff", "validation_status", "validation_log", "injection_suspected",
        "context_files", "context_tokens", "error", "actions", "copied_from", "duration_s", "completion_tokens", "reviewed")}
    posted = prompts.posted_note(f)
    out["posted"] = posted and {k: posted.get(k) for k in ("url", "by", "at", "issue_iid", "copied_from_job")}
    # Not posted from this analysis, but an earlier analysis of the same vulnerability was: its issue
    out["issue"] = None if posted else (issues or {}).get(f.uuid)
    mr = prompts.fix_mr(f)
    out["mr"] = mr and {k: mr.get(k) for k in ("url", "by", "at", "mr_iid", "copied_from_job")}
    out["original"] = prompts.original_time(f)
    out["gitlab_url"] = prompts.vulnerability_url(f, job, settings.gitlab_url)
    return out


@app.get("/api/jobs/{job_id}")
def get_job(job_id: int, user: User = Depends(current_user), db: Session = Depends(get_db)):
    job = _job_for(job_id, user, db)
    issues = prompts.earlier_issues(job)
    return {"id": job.id, "project_path": job.project_path, "project_id": job.project_id, "branch": job.branch,
            "sha": job.sha, "default_branch": job.default_branch, "status": job.status, "progress": job.progress,
            "error": job.error, "by": job.user.username, "can_act": job.user_id == user.id,
            "gitlab_url": settings.gitlab_url,
            "severities": job.severities, "thinking": job.thinking or "on",
            "created_at": job.created_at.isoformat() if job.created_at else None,
            "finished_at": job.finished_at.isoformat() if job.finished_at else None,
            "findings": [finding_json(f, job, issues) for f in job.findings]}


@app.post("/api/jobs/{job_id}/cancel")
def cancel_job(job_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request)
    job = _job_for(job_id, user, db, act=True)
    if job.status in ("queued", "running"):
        job.status, job.finished_at = "cancelled", utcnow()
        db.commit()
    return {"status": job.status}


@app.post("/api/jobs/{job_id}/rerun")
def rerun_job(job_id: int, request: Request, body: RerunIn | None = None, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    """A new analysis of the same commit; thinking on/off as the old one unless the body picks the other mode."""
    check_csrf(request)
    old = _job_for(job_id, user, db)
    thinking = (body and body.thinking) or old.thinking or "on"
    compare = thinking != (old.thinking or "on")  # "Run with thinking on/off": the model must answer again
    return create_job(JobIn(project_id=old.project_id, project_path=old.project_path, branch=old.branch,
                            sha=old.sha, severities=old.severities or SEVERITIES, thinking=thinking, compare=compare),
                      request, user, db)


@app.post("/api/jobs/{job_id}/retry-failed")
def retry_failed(job_id: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Analyzes this job's failed findings again; everything else in the job (results, posts, saved votes) stays."""
    check_csrf(request)
    job = _job_for(job_id, user, db, act=True)
    if job.status in ("queued", "running"):
        raise HTTPException(409, "This analysis is still running.")
    failed = [f for f in job.findings if f.status == "error"]
    if not failed:
        raise HTTPException(409, "This analysis has no failed findings.")
    n = _requeue(job, failed, user, db, f"Queued to retry {len(failed)} failed finding{'' if len(failed) == 1 else 's'}")
    return {"status": job.status, "retried": n}


@app.post("/api/jobs/{job_id}/analyze-findings")
def analyze_findings(job_id: int, body: AnalyzeFindingsIn, request: Request, user: User = Depends(current_user),
                     db: Session = Depends(get_db)):
    """Analyzes the picked failed or skipped findings within this analysis; everything else in it stays."""
    check_csrf(request)
    job = _job_for(job_id, user, db, act=True)
    if job.status in ("queued", "running"):
        raise HTTPException(409, "This analysis is still running.")
    wanted = set(body.finding_ids)
    picked = [f for f in job.findings if f.id in wanted]
    if len(picked) != len(wanted):
        raise HTTPException(400, "Some of the picked findings aren't part of this analysis.")
    wrong = [f for f in picked if f.status not in ("error", "skipped")]
    if wrong:
        raise HTTPException(409, "Only failed or skipped findings can be analyzed again"
                                 f" ({len(wrong)} of the picked findings are neither).")
    n = len(picked)
    _requeue(job, picked, user, db, f"Queued to analyze {n} selected finding{'' if n == 1 else 's'}")
    return {"status": job.status, "queued": n}


def _requeue(job: AnalysisJob, findings: list[Finding], user: User, db: Session, progress: str) -> int:
    """Sets the findings back to pending and queues the job; the worker resumes it and analyzes only those."""
    at = utcnow().isoformat()
    for f in findings:
        was = "skipped" if f.status == "skipped" else "failed"
        if f.status == "skipped":
            f.reasoning = ""  # the "Skipped: ..." note; the analysis writes its own
        f.status, f.error = "pending", None
        f.actions = [*(f.actions or []), {"type": f"analysis requested (was {was})", "url": None,
                                          "by": user.username, "at": at}]
    job.status, job.finished_at, job.error = "queued", None, None
    job.progress = progress
    db.commit()
    log.info("%s queues %s findings of job %s again", user.username, len(findings), job.id)
    return len(findings)


# ------------------------------------------------------------------ API: write-back (uses the acting user's token)
def _finding_for(fid: int, user: User, db: Session, act: bool = False) -> Finding:
    f = db.get(Finding, fid)
    if not f:
        raise HTTPException(404, "That finding doesn't exist.")
    _job_for(f.job_id, user, db, act)
    return f


def _record(f: Finding, user: User, what: str, url: str | None, db: Session, **extra):
    f.actions = [*(f.actions or []),
                 {"type": what, "url": url, "by": user.username, "at": utcnow().isoformat(), **extra}]
    db.commit()


class NoteIn(BaseModel):
    assign: Literal["me", "team"] = "me"


@app.post("/api/findings/{fid}/note")
def post_note(fid: int, request: Request, body: NoteIn | None = None, user: User = Depends(current_user),
              db: Session = Depends(get_db)):
    """Comments the analysis on the finding's issue, creating the issue if there is none. A new issue is assigned to
    the poster, or with assign=team to every security team member; with assign=team an existing issue gets the team
    added to its assignees. Each finding's analysis is posted once; the row lock stops two quick clicks from both
    posting."""
    check_csrf(request)
    assign = body.assign if body else "me"
    team = security_team.team(db)["members"] if assign == "team" else []
    if assign == "team" and not team:
        raise HTTPException(409, "No security team is set. Ask an administrator to choose one on the "
                                 "Admin › Security team page.")
    _finding_for(fid, user, db, act=True)
    f = db.get(Finding, fid, with_for_update=True, populate_existing=True)
    posted = prompts.posted_note(f)
    if posted:
        on = f" on issue #{posted['issue_iid']}" if posted.get("issue_iid") else ""
        src = f" from analysis #{posted['copied_from_job']}" if posted.get("copied_from_job") else ""
        raise HTTPException(409, f"The analysis was already posted{on}{src} by {posted.get('by')} "
                                 f"on {str(posted.get('at', ''))[:10]}.")
    job = f.job
    with gitlab_for(user) as gl:
        issue = gl.find_finding_issue(job.project_id, f.uuid, f.vulnerability_gid)
        created = issue is None
        team_ids = [m["id"] for m in team]
        assignees = []
        if created:
            issue = gl.create_finding_issue(
                job.project_id, prompts.issue_title(f),
                prompts.issue_markdown(f, job, settings.gitlab_url, gl.issue_marker(f.uuid)), f.vulnerability_gid,
                assignee_ids=team_ids or None)
            assignees = issue["assignees"]
        elif team:
            assignees = gl.add_issue_assignees(issue["project_id"], issue["iid"], team_ids)
        note = gl.issue_note(issue["project_id"], issue["iid"], prompts.note_markdown(f, job, settings.gitlab_url))
    url = f"{issue['web_url']}#note_{note['id']}" if note.get("id") else issue["web_url"]
    if not team:
        where = f"new issue #{issue['iid']} (assigned to you)" if created else f"issue #{issue['iid']}"
    else:
        where = (f"new issue #{issue['iid']} (assigned to the security team)" if created
                 else f"issue #{issue['iid']} (security team added as assignees)")
        kept = {a["id"] for a in assignees}
        missed = [m["username"] for m in team if m["id"] not in kept]
        if missed:  # GitLab leaves out users it can't assign, e.g. without access to the project
            where += "; GitLab didn't assign " + ", ".join(f"@{u}" for u in missed) + " (no access to the project?)"
    if created:
        vid = f.vulnerability_gid.rsplit("/", 1)[-1] if f.vulnerability_gid else ""
        if issue.get("link") == "created":
            where += f", created from vulnerability #{vid}"
        elif issue.get("link") == "related":
            where += f", linked to vulnerability #{vid}"
        else:
            where += f"; not linked to a vulnerability: {issue.get('link_error')}"
    _record(f, user, f"analysis posted on {where}", url, db, kind="note", issue_iid=issue["iid"], assigned_to=assign)
    return {"ok": True, "url": url, "where": where, "issue_iid": issue["iid"], "created": created}


def _review(f: Finding, user: User, verdict: str):
    """Records a person's verdict on the finding, keeping the model's in `from_verdict`."""
    if not f.reviewed:
        f.reviewed = {"by": user.username, "at": utcnow().isoformat(), "verdict": verdict, "from_verdict": f.verdict}
    else:
        f.reviewed = {**f.reviewed, "by": user.username, "at": utcnow().isoformat(), "verdict": verdict}
    f.verdict = verdict


def _dismiss_in_gitlab(f: Finding, user: User):
    comment = f"False positive (confirmed by {user.username} after automated triage): {f.reasoning[:3500]}"
    with gitlab_for(user) as gl:
        gl.dismiss_vulnerability(f.vulnerability_gid, comment)


@app.post("/api/findings/{fid}/dismiss")
def dismiss(fid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    check_csrf(request)
    f = _finding_for(fid, user, db, act=True)
    if not f.vulnerability_gid:
        raise HTTPException(409, "This finding has no vulnerability record yet (it isn't on the default branch). "
                                 "Post the analysis instead.")
    _dismiss_in_gitlab(f, user)
    if f.verdict != "false_positive":
        _review(f, user, "false_positive")
    _record(f, user, "dismissed as false positive", None, db)
    return {"ok": True}


@app.post("/api/findings/{fid}/false-positive")
def mark_false_positive(fid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """A person settles a Needs review finding as a false positive; it is also dismissed in GitLab when it has a
    vulnerability record there."""
    check_csrf(request)
    _finding_for(fid, user, db, act=True)
    f = db.get(Finding, fid, with_for_update=True, populate_existing=True)
    if f.status != "done" or f.verdict != "needs_review":
        raise HTTPException(409, "Only a finding that needs review can be marked as a false positive here.")
    dismissed = bool(f.vulnerability_gid)
    if dismissed:
        _dismiss_in_gitlab(f, user)
    _review(f, user, "false_positive")
    _record(f, user, "marked as false positive" + (" and dismissed in GitLab" if dismissed else ""), None, db)
    return {"ok": True, "dismissed": dismissed}


@app.post("/api/findings/{fid}/confirm")
def confirm_real(fid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """A person confirms a Needs review finding as real; the analysis is queued again to write and validate its fix
    (only this finding runs; see JobRunner.fix_confirmed)."""
    check_csrf(request)
    _finding_for(fid, user, db, act=True)
    f = db.get(Finding, fid, with_for_update=True, populate_existing=True)
    job = f.job
    if job.status in ("queued", "running"):
        raise HTTPException(409, "This analysis is still running.")
    if f.status != "done" or f.verdict != "needs_review":
        raise HTTPException(409, "Only a finding that needs review can be confirmed as real.")
    if f.fix:
        raise HTTPException(409, "This finding already has a proposed fix.")
    _review(f, user, "true_positive")
    f.status, f.error = "pending", None
    job.status, job.finished_at, job.error = "queued", None, None
    job.progress = "Queued to write the fix for a confirmed finding"
    _record(f, user, "confirmed as real; fix requested", None, db)
    log.info("%s confirmed finding %s of job %s as real", user.username, f.id, job.id)
    return {"status": job.status}


@app.post("/api/findings/{fid}/mr")
def open_fix_mr(fid: int, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Opens one merge request per finding; the row lock stops two quick clicks from both opening one."""
    check_csrf(request)
    _finding_for(fid, user, db, act=True)
    f = db.get(Finding, fid, with_for_update=True, populate_existing=True)
    done = prompts.fix_mr(f)
    if done:
        iid = f" !{done['mr_iid']}" if done.get("mr_iid") else ""
        src = f" from analysis #{done['copied_from_job']}" if done.get("copied_from_job") else ""
        raise HTTPException(409, f"A fix merge request{iid} was already opened{src} by {done.get('by')} "
                                 f"on {str(done.get('at', ''))[:10]}.")
    if not f.fix or not f.fix.get("edits"):
        raise HTTPException(409, "This finding has no proposed fix.")
    job = f.job
    with gitlab_for(user) as gl:
        originals = {e["file"]: gl.file_raw(job.project_id, e["file"], job.sha) for e in f.fix["edits"]}
        try:
            changed = apply_edits(originals, f.fix["edits"])
        except EditError as exc:
            raise HTTPException(409, str(exc)) from exc
        branch = f"vuln-fix/{job.sha[:8]}-{f.id}-{secrets.token_hex(2)}"
        title = f"Fix {f.title[:120]} in {f.file}"
        mr = gl.create_fix_mr(job.project_id, job.sha, job.branch, branch, changed, title, prompts.note_markdown(f, job, settings.gitlab_url))
    _record(f, user, f"fix merge request !{mr['iid']}", mr["web_url"], db, kind="mr", mr_iid=mr["iid"])
    return {"ok": True, "url": mr["web_url"], "iid": mr["iid"]}
