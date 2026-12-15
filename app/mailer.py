"""Email through the organization's SMTP relay. Set on the Admin › Email page; the VT_SMTP_* values in .env are the
defaults. Notifications are sent in the background, so a slow or broken relay never holds up a page."""
import logging
import smtplib
import ssl
import threading
from email.message import EmailMessage
from email.utils import make_msgid
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from . import app_settings
from .config import settings
from .security import decrypt_token, encrypt_token

log = logging.getLogger(__name__)

GROUP = "smtp"
SECURITY = ("starttls", "ssl", "none")
_FIELDS = ("host", "port", "security", "username", "from_addr", "app_url")
TIMEOUT_S = 30
BACKGROUND = True  # tests turn this off to send inline


class MailError(Exception):
    pass


_layout = Environment(loader=FileSystemLoader(Path(__file__).parent / "templates" / "email"),
                      autoescape=select_autoescape(default=True, default_for_string=True))


def render_html(**ctx) -> str:
    """The HTML part of an email, in the shared layout (templates/email/layout.html). Context:
    pill (label, tone: new|ok|bad|muted), title, intro (list of paragraphs), details (list of (label, value, url)),
    note (label, text, tone), buttons (list of (label, url, tone: approve|reject|primary|neutral)), steps (list of
    {title, intro, commands}), after (list of paragraphs), footer."""
    return _layout.get_template("layout.html").render(**ctx)


def smtp_config(db: Session) -> dict:
    saved = app_settings.load(db, GROUP)
    cfg = {"host": settings.smtp_host, "port": str(settings.smtp_port), "security": settings.smtp_security,
           "username": settings.smtp_user, "from_addr": settings.smtp_from, "app_url": settings.public_url,
           "password": settings.smtp_password}
    cfg.update({k: saved[k] for k in _FIELDS if k in saved})
    if saved.get("password"):
        try:
            cfg["password"] = decrypt_token(saved["password"])
        except ValueError:
            log.warning("Saved SMTP password can't be decrypted (secret key changed).")
    elif "password" in saved:  # removed on the Admin page
        cfg["password"] = ""
    cfg["port"] = int(cfg["port"]) if str(cfg["port"]).isdigit() else 587
    if cfg["security"] not in SECURITY:
        cfg["security"] = "starttls"
    return cfg


def save_smtp_config(db: Session, values: dict, password: str | None):
    """password None keeps the saved one; "" removes it."""
    out = {k: str(values[k]).strip() for k in _FIELDS}
    if password is not None:
        out["password"] = encrypt_token(password) if password else ""
    app_settings.save(db, GROUP, out)


def is_configured(cfg: dict) -> bool:
    return bool(cfg["host"] and cfg["from_addr"])


def _message(cfg: dict, to: list[str], subject: str, text: str, html: str | None,
             reply_to: str = "") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = cfg["from_addr"]
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    if reply_to and "@" in reply_to:
        msg["Reply-To"] = reply_to
    msg["Message-ID"] = make_msgid(domain=cfg["from_addr"].rsplit("@", 1)[-1] or None)
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    return msg


def _deliver(cfg: dict, msg: EmailMessage):
    """Hands the message to the relay. Tests replace this."""
    if settings.tls_verify is False:  # the admin turned TLS verification off for the whole app
        context = ssl._create_unverified_context()  # noqa: S323
    else:
        context = ssl.create_default_context(cafile=settings.tls_verify if isinstance(settings.tls_verify, str) else None)
    if cfg["security"] == "ssl":
        server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=TIMEOUT_S, context=context)
    else:
        server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=TIMEOUT_S)
    with server:
        if cfg["security"] == "starttls":
            server.starttls(context=context)
        if cfg["username"]:
            server.login(cfg["username"], cfg["password"])
        server.send_message(msg)


def send_now(db: Session, to: list[str], subject: str, text: str, html: str | None = None):
    """Sends and waits; raises MailError with a message for the admin."""
    cfg = smtp_config(db)
    if not is_configured(cfg):
        raise MailError("Email isn't set up. Enter the SMTP server and From address and save them first.")
    try:
        _deliver(cfg, _message(cfg, to, subject, text, html))
    except (OSError, smtplib.SMTPException) as exc:
        raise MailError(f"The mail server at {cfg['host']}:{cfg['port']} refused or couldn't be reached: {exc}") from exc


def send(db: Session, to: list[str], subject: str, text: str, html: str | None = None, reply_to: str = "") -> bool:
    """Sends in the background; failures are logged, never raised. False when there is no one to send to or email
    isn't set up."""
    to = sorted({a.strip() for a in to if a and "@" in a})
    cfg = smtp_config(db)  # read now: the request's database session is closed when the thread runs
    if not to:
        return False
    if not is_configured(cfg):
        log.warning("Email isn't set up; not sending \"%s\" to %s", subject, ", ".join(to))
        return False
    msg = _message(cfg, to, subject, text, html, reply_to)

    def run():
        try:
            _deliver(cfg, msg)
            log.info("Sent \"%s\" to %s", subject, ", ".join(to))
        except Exception as exc:  # noqa: BLE001 - a mail problem must never break the app
            log.error("Couldn't send \"%s\" to %s: %s", subject, ", ".join(to), exc)

    if BACKGROUND:
        threading.Thread(target=run, name="mail", daemon=True).start()
    else:
        run()
    return True
