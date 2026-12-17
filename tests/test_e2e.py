"""End to end: register, save token, pick a commit, run the analysis, open a fix MR."""
import json
import re
import shutil
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FIXTURE = Path(__file__).parent / "fixture_repo"


@pytest.fixture(scope="module")
def client(fake_services, monkeypatch_module):
    from app import gitlab_client
    monkeypatch_module.setattr(gitlab_client.GitLabClient, "checkout",
                               lambda self, url, sha, branch, dest: shutil.copytree(FIXTURE, dest))
    from app.main import app
    with TestClient(app) as c:
        yield c


@pytest.fixture(scope="module")
def monkeypatch_module():
    mp = pytest.MonkeyPatch()
    yield mp
    mp.undo()


def csrf(c, path):
    return re.search(r'name="csrf-token" content="([^"]+)"', c.get(path).text).group(1)


def test_full_flow(client, fake_services):
    c = client
    r = c.get("/login", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/register"  # first run: set up the administrator
    token = csrf(c, "/register")
    r = c.post("/register", data={"username": "alice", "password": "correct horse battery", "csrf": token},
               follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/settings"

    token = csrf(c, "/settings")
    r = c.post("/settings/token", data={"token": "wrong", "token_type": "access_token", "csrf": token})
    assert "rejected the token" in r.text
    r = c.post("/settings/token", data={"token": fake_services.TOKEN, "token_type": "access_token", "csrf": token})
    assert "Connected to GitLab as alice" in r.text and fake_services.TOKEN not in r.text

    h = {"X-CSRF-Token": csrf(c, "/")}
    assert c.get("/api/health").json()["llm"]["ok"]
    projects = c.get("/api/projects").json()
    assert projects[0]["path"] == "grp/app"
    branch = c.get("/api/projects/1/branches").json()[0]["name"]
    commit = c.get(f"/api/projects/1/commits?ref={branch}").json()[0]
    scan = c.get(f"/api/projects/1/commits/{commit['sha']}/scan?path=grp/app").json()
    assert scan["state"] == "finished" and scan["finding_count"] == 2

    assert c.post("/api/jobs", json={"project_id": 1, "project_path": "grp/app", "branch": branch,
                                     "sha": commit["sha"]}).status_code == 403  # no CSRF header
    job_id = c.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": branch,
                                                  "sha": commit["sha"], "severities": ["high", "low"]}).json()["id"]

    from app.analyzer import JobRunner
    from app.worker import _claim_next
    assert _claim_next() == job_id
    JobRunner(job_id).run()

    job = c.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done", job["error"]
    real, fp = job["findings"]  # sorted by severity
    assert real["uuid"] == "uuid-1" and real["verdict"] == "true_positive"
    assert real["code_flows"][0] == {"file": "app.py", "line": 12, "kind": "source"}
    assert "+    cur.execute(\"SELECT * FROM users WHERE name = ?\", (name,))" in real["diff"]
    assert real["validation_status"] == "not_configured"
    assert real["injection_suspected"] is True
    assert fp["verdict"] == "false_positive" and fp["fix"] is None

    r = c.post(f"/api/findings/{real['id']}/mr", headers=h).json()
    assert r["iid"] == 7
    committed = fake_services.gitlab.state["last_commit"]
    assert committed["actions"][0]["file_path"] == "app.py"
    assert "(name,)" in committed["actions"][0]["content"]
    # One merge request per finding: the button turns into "opened" and a second click is refused.
    fake_services.gitlab.state["last_commit"] = None
    r = c.post(f"/api/findings/{real['id']}/mr", headers=h)
    assert r.status_code == 409 and "merge request !7 was already opened by alice" in r.json()["detail"]
    assert fake_services.gitlab.state["last_commit"] is None
    real = c.get(f"/api/jobs/{job_id}").json()["findings"][0]
    assert real["mr"]["mr_iid"] == 7 and real["mr"]["url"].endswith("/merge_requests/7")

    # First post creates a confidential issue assigned to the poster, then comments on it.
    r = c.post(f"/api/findings/{fp['id']}/note", headers=h).json()
    assert r["created"] is True and r["where"].startswith("new issue #1 (assigned to you); not linked to a vulnerability: ")
    assert "only default-branch pipelines" in r["where"]
    issue = fake_services.gitlab.state["issues"][0]
    assert issue["assignee_ids"] == [1] and issue["confidential"] is True
    assert "[Low] Hard-coded value in query in app.py:17" == issue["title"]
    assert f"vulntriage-finding: {fp['uuid']}" in issue["description"] and len(issue["notes"]) == 1
    # Without a vulnerability record, the issue and the comment still say which finding it is and where to see it.
    table = issue["description"].split("| --- | --- |\n", 1)[1]
    assert table.startswith(f"| Vulnerability | Finding `{fp['uuid']}` in the [pipeline #")
    assert "/-/pipelines/" in table.split("\n")[0] and f"| Finding ID | `{fp['uuid']}` |" in table
    assert f"Vulnerability: Finding `{fp['uuid']}` in the [pipeline #" in issue["notes"][0]
    # The same analysis can't be posted twice; the job shows where it went.
    r = c.post(f"/api/findings/{fp['id']}/note", headers=h)
    assert r.status_code == 409 and "already posted on issue #1 by alice" in r.json()["detail"]
    assert len(issue["notes"]) == 1
    fp = c.get(f"/api/jobs/{job_id}").json()["findings"][1]
    assert fp["posted"]["issue_iid"] == 1 and fp["posted"]["url"].endswith("#note_501")
    from app.config import settings
    assert fp["gitlab_url"] == f"{settings.gitlab_url}/grp/app/-/pipelines/10/security"
    # A new analysis (run again) finds that issue and only adds a comment.
    rerun_id = c.post(f"/api/jobs/{job_id}/rerun", headers=h).json()["id"]
    assert _claim_next() == rerun_id
    JobRunner(rerun_id).run()
    fp2 = c.get(f"/api/jobs/{rerun_id}").json()["findings"][1]
    assert fp2["copied_from"]["job"] == job_id and fp2["verdict"] == fp["verdict"]  # same code: not asked again
    # The copied analysis is the one already posted, so it isn't posted again.
    assert fp2["uuid"] == fp["uuid"] and fp2["posted"]["issue_iid"] == 1 and fp2["posted"]["copied_from_job"] == job_id
    assert fp2["posted"]["url"] == fp["posted"]["url"]
    r = c.post(f"/api/findings/{fp2['id']}/note", headers=h)
    assert r.status_code == 409 and f"from analysis #{job_id}" in r.json()["detail"] and len(issue["notes"]) == 1
    # The same goes for the fix merge request of a copied analysis.
    real2 = c.get(f"/api/jobs/{rerun_id}").json()["findings"][0]
    assert real2["copied_from"]["job"] == job_id and real2["mr"]["mr_iid"] == 7
    assert real2["mr"]["copied_from_job"] == job_id
    r = c.post(f"/api/findings/{real2['id']}/mr", headers=h)
    assert r.status_code == 409 and f"!7 was already opened from analysis #{job_id}" in r.json()["detail"]
    assert fake_services.gitlab.state["last_commit"] is None
    # A new result from the model can be posted: it finds that issue and only adds a comment.
    from app.db import Finding, SessionLocal
    with SessionLocal() as db:
        db.get(Finding, fp2["id"]).copied_from = None
        db.commit()
    assert c.get(f"/api/jobs/{rerun_id}").json()["findings"][1]["posted"] is None
    r = c.post(f"/api/findings/{fp2['id']}/note", headers=h).json()
    assert r["created"] is False and r["issue_iid"] == 1 and r["url"].endswith("#note_502")
    assert len(fake_services.gitlab.state["issues"]) == 1 and len(issue["notes"]) == 2
    r = c.post(f"/api/findings/{fp['id']}/dismiss", headers=h)
    assert r.status_code == 409  # no vulnerability record on a feature branch

    _check_report(c, job_id, fake_services)

    page = c.get(f"/jobs/{job_id}")
    assert page.status_code == 200 and "Analysis #" in page.text
    assert 'id="post-selected"' in page.text and 'id="pick-all"' in page.text and "GitLab issue" in page.text


def test_validation_runs_configured_commands(client, fake_services):
    from sqlalchemy import update
    from app.db import Finding, ProjectConfig, SessionLocal
    from app.analyzer import JobRunner
    from app.worker import _claim_next
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # force a fresh analysis
        db.add(ProjectConfig(gitlab_project_id=1, test_cmd="python3 -c \"import ast,sys; ast.parse(open('app.py').read())\"",
                             rescan_cmd="! grep -n \"'%s'\" {files}"))
        db.commit()
    h = {"X-CSRF-Token": csrf(client, "/")}
    sha = fake_services.SHA
    job_id = client.post(f"/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                        "branch": "feature/login", "sha": sha}).json()["id"]
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    real = client.get(f"/api/jobs/{job_id}").json()["findings"][0]
    assert real["verdict"] == "true_positive"
    assert real["validation_status"] == "passed", real["validation_log"]
    assert "[rescan: ok]" in real["validation_log"]


def test_cache_reuses_identical_analysis(client, fake_services):
    from app.analyzer import JobRunner
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                       "branch": "feature/login", "sha": fake_services.SHA}).json()["id"]
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    real = client.get(f"/api/jobs/{job_id}").json()["findings"][0]
    assert real["validation_status"] == "passed"


def test_default_severities_skip_low(client, fake_services):
    from app.analyzer import JobRunner
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                       "branch": "feature/login", "sha": fake_services.SHA}).json()["id"]
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["severities"] == ["critical", "high"]
    high, low = job["findings"]
    assert high["severity"] == "high" and high["status"] == "done"
    assert low["severity"] == "low" and low["status"] == "skipped" and "wasn't selected" in low["reasoning"]
    assert not low["votes"]


def test_bad_severities_rejected(client, fake_services):
    h = {"X-CSRF-Token": csrf(client, "/")}
    for bad in ([], ["bogus"]):
        r = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                      "branch": "feature/login", "sha": fake_services.SHA,
                                                      "severities": bad})
        assert r.status_code == 400


def test_resume_keeps_finished_findings(client, fake_services, monkeypatch):
    """A job interrupted mid-analysis (restart, upgrade) keeps its results and continues where it stopped."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, Finding, SessionLocal
    from app.llm_client import LLMClient
    from app.worker import _claim_next, recover_interrupted
    h = {"X-CSRF-Token": csrf(client, "/")}
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # no reuse of earlier results
        db.commit()
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"]}).json()["id"]
    assert _claim_next() == job_id

    # Let the High finding finish and the Low one get one triage vote, then "kill the container".
    # The findings and votes run in parallel, so count the Low finding's votes under a lock.
    import threading
    real_chat, calls, lock = LLMClient.chat_json, [], threading.Lock()
    crash = {"on": True, "low_votes": 0}

    def chat(self, system, user, *a, **kw):
        low_vote = "app.py:17" in user and "triaging" in system
        with lock:
            calls.append("triage" if "triaging" in system else "fix")
            crash["low_votes"] += low_vote
            stop = crash["on"] and low_vote and crash["low_votes"] > 1
        if stop:
            raise KeyboardInterrupt("container stopped")
        return real_chat(self, system, user, *a, **kw)
    monkeypatch.setattr(LLMClient, "chat_json", chat)
    with pytest.raises(KeyboardInterrupt):
        JobRunner(job_id).run()
    with SessionLocal() as db:
        high, low = db.get(AnalysisJob, job_id).findings
        assert high.status == "done" and high.verdict == "true_positive"
        assert low.status == "analyzing" and len(low.llm_log) == 1  # one vote saved before the stop
        high_id = high.id

    recover_interrupted()  # what the worker does when it starts again
    calls.clear()
    crash["on"] = False
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done"
    high, low = job["findings"]
    assert high["id"] == high_id and high["verdict"] == "true_positive"  # kept, not redone
    assert low["verdict"] == "false_positive"
    assert calls == ["triage", "triage"]  # only the two missing votes of the interrupted finding


def test_nul_characters_in_model_replies_are_dropped(client, fake_services, monkeypatch):
    """PostgreSQL text can't hold NUL (0x00); a model reply containing one must not fail the analysis."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    from app.llm_client import LLMClient
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # no reuse of earlier results
        db.commit()
    real_chat = LLMClient.chat_json

    def chat(self, *a, **kw):
        res, raw = real_chat(self, *a, **kw)
        if isinstance(res.get("reasoning"), str):
            res = {**res, "reasoning": "linear\x00-time " + res["reasoning"], "note\x00": ["a\x00b"]}
        return res, raw + "\x00"
    monkeypatch.setattr(LLMClient, "chat_json", chat)
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"]}).json()["id"]
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done", job.get("error")
    with SessionLocal() as db:
        for f in db.query(Finding).filter(Finding.job_id == job_id):
            assert f.status == "done"
            assert "linear-time " in f.reasoning and "\x00" not in f.reasoning
            assert "\\u0000" not in json.dumps([f.votes, f.llm_log, f.evidence, f.fix])  # NUL is written as \u0000


def test_admin_llm_settings(client):
    token = csrf(client, "/admin")
    assert "Local model (vLLM)" not in client.get("/settings").text  # lives on the Admin page now
    page = client.get("/admin").text
    assert "Local model (vLLM)" in page
    base = re.search(r'name="base_url" value="([^"]+)"', page).group(1)
    r = client.post("/admin/llm", data={"base_url": base, "model": "other-model", "api_key": "sekrit-key-123",
                                        "structured_output": "1", "timeout_s": "120", "csrf": token})
    assert "Model settings saved" in r.text and "sekrit-key-123" not in r.text
    health = client.get("/api/health").json()["llm"]
    assert not health["ok"] and "other-model" in health["detail"]
    from app.llm_client import llm_config
    cfg = llm_config()
    assert cfg["api_key"] == "sekrit-key-123" and cfg["timeout_s"] == 120
    assert cfg["parallel"] == 4  # left blank: the .env default
    r = client.post("/admin/llm", data={"base_url": base, "model": "other-model", "timeout_s": "120", "parallel": "2",
                                        "csrf": token})
    assert "Model settings saved" in r.text and 'name="parallel" type="number" min="1" max="32" value="2"' in r.text
    assert llm_config()["parallel"] == 2
    assert llm_config()["max_tokens"] == 4096
    r = client.post("/admin/llm", data={"base_url": base, "model": "other-model", "timeout_s": "120", "max_tokens": "8192",
                                        "csrf": token})
    assert 'name="max_tokens" type="number" min="1024" max="32768" value="8192"' in r.text
    assert llm_config()["max_tokens"] == 8192
    for bad in ("512", "40000", "x"):
        r = client.post("/admin/llm", data={"base_url": base, "model": "m", "timeout_s": "120", "max_tokens": bad,
                                            "csrf": token})
        assert "reply limit between 1024 and 32768 tokens" in r.text
    assert llm_config()["context_budget"] == 100000
    r = client.post("/admin/llm", data={"base_url": base, "model": "other-model", "timeout_s": "120",
                                        "context_budget": "60,000", "csrf": token})
    assert 'name="context_budget" type="number" min="4000" max="1000000" step="1000" value="60000"' in r.text
    assert llm_config()["context_budget"] == 60000
    for bad in ("1000", "2000000", "x"):
        r = client.post("/admin/llm", data={"base_url": base, "model": "m", "timeout_s": "120", "context_budget": bad,
                                            "csrf": token})
        assert "code budget between 4000 and 1000000 tokens" in r.text
    assert llm_config()["context_budget"] == 60000
    for bad in ("0", "33", "x"):
        r = client.post("/admin/llm", data={"base_url": base, "model": "m", "timeout_s": "120", "parallel": bad,
                                            "csrf": token})
        assert "between 1 and 32 parallel requests" in r.text
    r = client.post("/admin/llm", data={"base_url": "ftp://nope", "model": "x", "timeout_s": "120", "csrf": token})
    assert "must start with http" in r.text
    r = client.post("/admin/llm/reset", data={"csrf": token})
    assert "reset to the values in .env" in r.text
    assert client.get("/api/health").json()["llm"]["ok"]
    assert llm_config()["context_budget"] == 100000


@pytest.fixture
def directory(monkeypatch):
    """ldap3's in-memory directory with a service account and two Windows users."""
    from ldap3 import MOCK_SYNC, Connection, Server
    from app import ldap_auth
    server = Server("mock")
    seed = Connection(server, client_strategy=MOCK_SYNC)
    seed.strategy.add_entry("CN=svc,DC=corp,DC=test", {"userPassword": "svc-pass", "objectClass": "person"})
    for sam, name in (("jdoe", "John Doe"), ("alice", "Alice Local")):
        seed.strategy.add_entry(f"CN={name},OU=Staff,DC=corp,DC=test", {
            "userPassword": f"{sam}-windows-pw", "objectClass": ["top", "person", "user"], "objectCategory": "person",
            "sAMAccountName": sam, "displayName": name, "mail": f"{sam}@corp.test"})
    monkeypatch.setattr(ldap_auth, "_server", lambda cfg: server)
    monkeypatch.setattr(ldap_auth, "_CONNECTION_OPTIONS", {"client_strategy": MOCK_SYNC})
    return server


def test_windows_sign_in(client, directory):
    from fastapi.testclient import TestClient
    from app.main import app
    token = csrf(client, "/admin")
    settings_form = {"enabled": "1", "server_url": "ldaps://dc01.corp.test:636", "domain": "corp.test",
                     "base_dn": "DC=corp,DC=test", "bind_dn": "CN=svc,DC=corp,DC=test", "bind_password": "svc-pass",
                     "user_filter": "", "verify_cert": "1", "csrf": token}
    r = client.post("/admin/ldap", data={**settings_form, "server_url": "http://nope"})
    assert "server URL must look like" in r.text
    r = client.post("/admin/ldap", data=settings_form)
    assert "Windows sign-in is on" in r.text and "svc-pass" not in r.text
    r = client.post("/admin/ldap/test", data={"lookup": "CORP\\jdoe", "csrf": token})
    assert "Test passed" in r.text and "CN=John Doe" in r.text

    with TestClient(app) as w:
        page = w.get("/login").text
        assert "Windows account" in page and "/register" not in page  # no self-service sign-up
        token = csrf(w, "/login")
        assert "wrong" in w.post("/login", data={"username": "jdoe", "password": "nope", "csrf": token}).text
        r = w.post("/login", data={"username": "jdoe", "password": "", "csrf": token})  # never an anonymous bind
        assert r.status_code == 422 or "wrong" in r.text
        from app import ldap_auth
        from app.db import SessionLocal
        with SessionLocal() as db, pytest.raises(ldap_auth.LDAPAuthError):
            ldap_auth.authenticate(ldap_auth.ldap_config(db), "jdoe", "")
        r = w.post("/login", data={"username": "CORP\\jdoe", "password": "jdoe-windows-pw", "csrf": token},
                   follow_redirects=False)
        assert r.status_code == 303  # first sign-in creates the profile
        settings_page = w.get("/settings").text
        assert "Windows account" in settings_page and 'action="/settings/password"' not in settings_page
        token = csrf(w, "/settings")
        r = w.post("/settings/password", data={"current": "x", "new": "y" * 12, "csrf": token})
        assert "change its password in Windows" in r.text
        assert w.get("/admin").status_code == 403

        # A local account with the same name is never taken over by Windows sign-in.
        token = csrf(w, "/login")
        w.post("/logout", data={"csrf": csrf(w, "/settings")})
        r = w.post("/login", data={"username": "alice", "password": "alice-windows-pw", "csrf": csrf(w, "/login")})
        assert "wrong" in r.text

    from app.db import SessionLocal, User
    from sqlalchemy import select
    with SessionLocal() as db:
        u = db.scalar(select(User).where(User.username == "jdoe"))
        assert u.is_windows and u.display_name == "John Doe" and u.email == "jdoe@corp.test" and not u.is_admin
        assert u.password_hash == "windows"
    r = client.post("/admin/ldap", data={**settings_form, "enabled": "", "bind_password": "",
                                         "csrf": csrf(client, "/admin")})
    assert "Windows sign-in is off" in r.text
    from app import ldap_auth
    with SessionLocal() as db:
        assert ldap_auth.ldap_config(db)["bind_password"] == "svc-pass"  # blank kept the saved password


def test_registration_closed_after_first_admin(client):
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as anon:
        assert anon.get("/register", follow_redirects=False).headers["location"] == "/login"
        token = csrf(anon, "/login")
        r = anon.post("/register", data={"username": "mallory", "password": "x" * 14, "csrf": token})
        assert r.status_code == 403


def test_admin_pages_and_user_creation(client):
    token = csrf(client, "/admin")
    r = client.post("/admin/users", data={"username": "bob", "password": "another long password", "csrf": token})
    assert r.status_code == 200 and "Added bob" in r.text
    r = client.post("/admin/users", data={"username": "bob", "password": "another long password", "csrf": token})
    assert "is taken" in r.text
    assert client.get("/history").status_code == 200
    assert "System status" in client.get("/settings").text and client.get("/").status_code == 200


def test_non_admin_cannot_change_llm_settings(fake_services, client):
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as bob:
        token = csrf(bob, "/login")
        bob.post("/login", data={"username": "bob", "password": "another long password", "csrf": token})
        token = csrf(bob, "/settings")
        assert "Local model (vLLM)" not in bob.get("/settings").text
        assert bob.get("/admin").status_code == 403
        for path, data in (("/admin/llm", {"base_url": "http://evil:1/v1", "model": "m", "timeout_s": "60"}),
                           ("/admin/llm/reset", {}), ("/admin/ldap", {"enabled": "1"}), ("/admin/ldap/test", {}),
                           ("/admin/security-team", {"group_id": "50", "member": "11"})):
            assert bob.post(path, data={**data, "csrf": token}).status_code == 403
        assert bob.get("/api/admin/gitlab/groups").status_code == 403
        assert bob.get("/api/admin/gitlab/groups/50/members").status_code == 403
        assert "models" not in bob.get("/api/health").json()["llm"]  # served models are for admins
        assert bob.get("/jobs/1/report.xlsx").status_code == 400  # no GitLab token: can't prove project access


def _check_report(c, job_id, fake_services):
    """The Excel report lists every finding with its posted state and links back to GitLab."""
    from io import BytesIO
    from openpyxl import load_workbook
    r = c.get(f"/jobs/{job_id}/report.xlsx")
    assert r.status_code == 200 and r.headers["content-type"].startswith("application/vnd.openxmlformats")
    assert f'filename="securefix-grp-app-{fake_services.SHA[:8]}-analysis-{job_id}.xlsx"' in r.headers["content-disposition"]
    wb = load_workbook(BytesIO(r.content))
    assert wb.sheetnames == ["Summary", "Findings"]
    ws = wb["Findings"]
    head = [cell.value for cell in ws[1]]
    assert head[:10] == ["#", "Severity", "Verdict", "Confidence", "Finding", "CWE", "Location", "GitLab issue",
                         "Link", "Analysis posted"]
    job = c.get(f"/api/jobs/{job_id}").json()
    rows = {row[4].value: row for row in ws.iter_rows(min_row=2)}
    assert len(rows) == len(job["findings"])
    col = {name: i for i, name in enumerate(head)}
    for f in job["findings"]:
        row = rows[f["title"]]
        assert row[col["Severity"]].value == f["severity"].capitalize()
        assert row[col["Link"]].hyperlink.target == f["gitlab_url"]
        assert row[col["Location"]].value.startswith(f"{f['file']}:{f['start_line']}")
        if f["posted"]:
            assert row[col["Analysis posted"]].value == "Yes"
            assert row[col["GitLab issue"]].value == f"#{f['posted']['issue_iid']}"
            assert row[col["GitLab issue"]].hyperlink.target == f["posted"]["url"].split("#note_")[0]
        else:
            assert row[col["Analysis posted"]].value == "No" and not row[col["GitLab issue"]].value
    real = next(f for f in job["findings"] if f["verdict"] == "true_positive")
    assert rows[real["title"]][col["Fix MR"]].value == "!7"
    assert "SecureFix analysis report" == wb["Summary"]["B2"].value


def test_report_text_is_never_a_formula():
    from io import BytesIO
    from types import SimpleNamespace as NS
    from openpyxl import load_workbook
    from app.report import build_report
    f = NS(id=1, uuid="u", vulnerability_gid=None, title="=HYPERLINK(\"http://evil\",\"x\")", severity="high",
           scanner="semgrep", cwe="CWE-89", file="app.py", start_line=3, end_line=3, status="done",
           verdict="true_positive", confidence=0.9, reasoning="+cmd|' /C calc'!A0", fix=None, diff="",
           validation_status=None, error=None, actions=[], copied_from=None, duration_s=None, completion_tokens=None)
    job = NS(id=5, project_path="grp/app", branch="main", sha="a" * 40, pipeline_id=None, status="done",
             user=NS(username="alice"), created_at=None, finished_at=None, severities=None, thinking=None, budget=100000,
             findings=[f])
    ws = load_workbook(BytesIO(build_report(job, "https://gl", "alice")))["Findings"]
    assert ws["E2"].data_type == "s" and ws["E2"].value.startswith("=HYPERLINK")
    assert ws["V2"].data_type == "s" and ws["V2"].value == "+cmd|' /C calc'!A0"  # control character dropped


def test_vulnerability_url():
    from types import SimpleNamespace as NS
    from app.prompts import vulnerability_url
    job = NS(project_path="grp/app", pipeline_id=10)
    assert vulnerability_url(NS(vulnerability_gid="gid://gitlab/Vulnerability/42"), job, "https://gl") \
        == "https://gl/grp/app/-/security/vulnerabilities/42"
    assert vulnerability_url(NS(vulnerability_gid=None), job, "https://gl") == "https://gl/grp/app/-/pipelines/10/security"
    assert vulnerability_url(NS(vulnerability_gid=None), NS(project_path="grp/app", pipeline_id=None), "https://gl") is None


def _run_fresh_job(client, h, fake_services, parallel):
    """Runs the High + Low findings of the fixture commit from scratch with the given parallel setting."""
    from sqlalchemy import update
    from app import app_settings
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    from app.worker import _claim_next
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # no reuse of earlier results
        app_settings.save(db, "llm", {"parallel": str(parallel)})
        db.commit()
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"]}).json()["id"]
    assert _claim_next() == job_id
    load = fake_services.vllm.state.load
    load.update(peak=0, delay=0.2)
    try:
        JobRunner(job_id).run()
    finally:
        load["delay"] = 0.0
    return job_id, load["peak"]


def test_parallel_requests_same_results(client, fake_services):
    from app import app_settings
    from app.db import SessionLocal
    h = {"X-CSRF-Token": csrf(client, "/")}
    try:
        serial_id, serial_peak = _run_fresh_job(client, h, fake_services, 1)
        parallel_id, parallel_peak = _run_fresh_job(client, h, fake_services, 4)
    finally:
        with SessionLocal() as db:
            app_settings.clear(db, "llm")
    assert serial_peak == 1
    assert 1 < parallel_peak <= 4
    keys = ("uuid", "status", "verdict", "confidence", "votes", "reasoning", "evidence", "diff", "validation_status")
    serial, parallel = (client.get(f"/api/jobs/{i}").json() for i in (serial_id, parallel_id))
    assert parallel["status"] == "done"
    assert [{k: f[k] for k in keys} for f in serial["findings"]] == [{k: f[k] for k in keys} for f in parallel["findings"]]


def test_cancel_while_parallel(client, fake_services, monkeypatch):
    """Cancelling stops the parallel requests; unfinished findings stay pending, nothing is marked as an error."""
    from sqlalchemy import update
    from app import app_settings
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, Finding, SessionLocal
    from app.llm_client import LLMClient
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))
        app_settings.save(db, "llm", {"parallel": "4"})
        db.commit()
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"]}).json()["id"]
    assert _claim_next() == job_id
    real_chat = LLMClient.chat_json

    def chat(self, *a, **kw):
        with SessionLocal() as db:  # the user presses Cancel while the first requests are out
            db.execute(update(AnalysisJob).where(AnalysisJob.id == job_id).values(status="cancelled"))
            db.commit()
        return real_chat(self, *a, **kw)
    monkeypatch.setattr(LLMClient, "chat_json", chat)
    try:
        JobRunner(job_id).run()
    finally:
        with SessionLocal() as db:
            app_settings.clear(db, "llm")
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "cancelled" and job["progress"] == "Cancelled"
    statuses = {f["status"] for f in job["findings"]}
    assert statuses <= {"pending", "done"} and "pending" in statuses, statuses


def _forget_results():
    """Earlier tests' analyses can't be reused or copied."""
    from sqlalchemy import update
    from app.db import Finding, SessionLocal
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))
        db.commit()


def _new_job(client, h, fake_services):
    from app.worker import _claim_next
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"]}).json()["id"]
    assert _claim_next() == job_id
    return job_id


def _count_calls(monkeypatch, fail=None):
    """Counts model calls by finding line; fail(system, user, n) may raise instead of answering."""
    import threading
    from app.llm_client import LLMClient
    real, calls, lock = LLMClient.chat_json, [], threading.Lock()

    def chat(self, system, user, *a, **kw):
        with lock:
            calls.append(("triage" if "triaging" in system else "fix", "app.py:17" in user and "low" or "high"))
            n = len([c for c in calls if c == calls[-1]])
        if fail:
            fail(system, user, n)
        return real(self, system, user, *a, **kw)
    monkeypatch.setattr(LLMClient, "chat_json", chat)
    return calls


def test_copies_analysis_from_earlier_scan(client, fake_services, monkeypatch):
    """A later analysis copies the earlier result instead of asking the model: at another commit when the vulnerability,
    lines and code are the same; at the same commit whenever the earlier analysis finished the finding."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, Finding, SessionLocal
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    calls = _count_calls(monkeypatch)
    first = _new_job(client, h, fake_services)
    JobRunner(first).run()
    assert calls and client.get(f"/api/jobs/{first}").json()["findings"][0]["copied_from"] is None
    other_sha = "b" * 40
    with SessionLocal() as db:  # as if analyzed at another commit before code keys: no key, no exact cache match
        db.execute(update(Finding).where(Finding.job_id == first).values(code_key="", cache_key=""))
        db.execute(update(AnalysisJob).where(AnalysisJob.id == first).values(sha=other_sha))
        db.commit()

    calls.clear()
    second = _new_job(client, h, fake_services)
    JobRunner(second).run()
    assert calls == []
    old, new = (client.get(f"/api/jobs/{j}").json()["findings"] for j in (first, second))
    for o, n in zip(old, new):
        assert n["status"] == "done" and n["copied_from"]["job"] == first and n["copied_from"]["finding"] == o["id"]
        assert n["copied_from"]["sha"] == other_sha and n["copied_from"]["why"] == "same vulnerability, lines and code"
        assert (n["verdict"], n["confidence"], n["reasoning"], n["diff"]) == (o["verdict"], o["confidence"], o["reasoning"], o["diff"])
        assert n["posted"] is None  # the earlier analysis wasn't posted either
    with SessionLocal() as db:  # the old findings' keys were worked out from that commit's files
        keys = {f.code_key for f in db.get(AnalysisJob, first).findings}
        assert "" not in keys and "-" not in keys
    page = client.get(f"/jobs/{second}")
    assert page.status_code == 200

    # Posting the earlier analysis after it was copied: the copy shows it as posted and refuses a second comment.
    r = client.post(f"/api/findings/{old[0]['id']}/note", headers=h)
    assert r.status_code == 200
    notes = len(fake_services.gitlab.state["issues"][-1]["notes"])
    new = client.get(f"/api/jobs/{second}").json()["findings"]
    assert new[0]["posted"]["url"] == r.json()["url"] and new[0]["posted"]["copied_from_job"] == first
    assert all(n["posted"] is None for n in new[1:])
    r = client.post(f"/api/findings/{new[0]['id']}/note", headers=h)
    assert r.status_code == 409 and len(fake_services.gitlab.state["issues"][-1]["notes"]) == notes

    # At another commit, code changed (different key) or the finding moved: the model analyzes it again.
    with SessionLocal() as db:
        db.execute(update(Finding).values(code_key="changed", cache_key=""))
        db.execute(update(AnalysisJob).where(AnalysisJob.id.in_((first, second))).values(sha=other_sha))
        db.commit()
    third = _new_job(client, h, fake_services)
    JobRunner(third).run()
    assert ("triage", "high") in calls and ("triage", "low") in calls
    assert all(f["copied_from"] is None for f in client.get(f"/api/jobs/{third}").json()["findings"])

    # At the same commit, a later pipeline may report the trace differently (another code key): still copied, also
    # from the other thinking mode.
    with SessionLocal() as db:
        db.execute(update(Finding).where(Finding.job_id == third).values(code_key="other-trace", cache_key=""))
        db.commit()
    calls.clear()
    fourth = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                       "sha": fake_services.SHA, "severities": ["high", "low"],
                                                       "thinking": "off"}).json()["id"]
    assert _claim_next() == fourth
    JobRunner(fourth).run()
    assert calls == []
    for f in client.get(f"/api/jobs/{fourth}").json()["findings"]:
        assert f["copied_from"]["job"] == third and f["copied_from"]["why"] == "same vulnerability at the same commit"


def test_shows_issue_posted_by_earlier_analysis(client, fake_services, monkeypatch):
    """A finding analyzed again (not copied) shows the issue an earlier analysis of the same vulnerability was posted
    to, and posting it adds a comment there."""
    from io import BytesIO
    from openpyxl import load_workbook
    from app.analyzer import JobRunner
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    _count_calls(monkeypatch)
    first = _new_job(client, h, fake_services)
    JobRunner(first).run()
    target = client.get(f"/api/jobs/{first}").json()["findings"][0]
    r = client.post(f"/api/findings/{target['id']}/note", headers=h).json()
    iid = r["issue_iid"]

    _forget_results()  # the next analysis asks the model again instead of copying
    second = _new_job(client, h, fake_services)
    JobRunner(second).run()
    found = {f["uuid"]: f for f in client.get(f"/api/jobs/{second}").json()["findings"]}
    again = found[target["uuid"]]
    assert again["copied_from"] is None and again["posted"] is None
    assert again["issue"]["issue_iid"] == iid and again["issue"]["job"] == first and "#note_" not in again["issue"]["url"]

    ws = load_workbook(BytesIO(client.get(f"/jobs/{second}/report.xlsx").content))["Findings"]
    head = [c.value for c in ws[1]]
    row = next(r for r in ws.iter_rows(min_row=2) if r[head.index("Finding")].value == again["title"])
    assert row[head.index("GitLab issue")].value == f"#{iid}" and row[head.index("Analysis posted")].value == "No"

    issue = next(i for i in fake_services.gitlab.state["issues"] if i["iid"] == iid)
    notes = len(issue["notes"])
    r = client.post(f"/api/findings/{again['id']}/note", headers=h).json()
    assert r["created"] is False and r["issue_iid"] == iid and len(issue["notes"]) == notes + 1
    again = next(f for f in client.get(f"/api/jobs/{second}").json()["findings"] if f["id"] == again["id"])
    assert again["posted"]["issue_iid"] == iid and again["issue"] is None


def test_streamed_replies_time_out_only_when_vllm_stalls(client, fake_services, monkeypatch):
    """Replies are streamed: a long reply that keeps arriving isn't cut off by the timeout; a stalled one is retried
    once, then fails with a message that says vLLM stalled (not that it can't be reached)."""
    import httpx
    from app import llm_client, prompts
    from app.llm_client import LLMClient, LLMError
    monkeypatch.setattr(llm_client, "RETRY_PAUSE_S", 0)
    st = fake_services.vllm.state.stream
    ask = ("triage", prompts.TRIAGE_SYSTEM, "Location: app.py:7-7", prompts.TRIAGE_SCHEMA)
    llm = LLMClient()
    llm.cfg["timeout_s"] = 1
    llm.http.timeout = httpx.Timeout(1, connect=5)
    try:
        st["gap"] = 0.4  # five pieces 0.4 s apart: 2 s in all, twice the timeout, but never silent for 1 s
        usage = []
        res, _ = llm.chat_json(*ask[1:], ask[0], usage=usage)
        assert res["verdict"] == "true_positive" and usage and usage[0] > 0
        st["gap"] = 0.0

        before, st["stall"] = st["requests"], 1  # stalls once: the retry answers
        res, _ = llm.chat_json(*ask[1:], ask[0])
        assert res["verdict"] == "true_positive" and st["requests"] == before + 2

        st["stall"] = 2  # stalls twice: fails, and says what happened
        with pytest.raises(LLMError) as err:
            llm.chat_json(*ask[1:], ask[0])
        assert "sent nothing for 1 s" in str(err.value) and "Can't reach" not in str(err.value)

        st["plain"] = True  # a server or proxy that ignores "stream" and answers plain JSON
        res, _ = llm.chat_json(*ask[1:], ask[0])
        assert res["verdict"] == "true_positive"
    finally:
        st.update(gap=0.0, stall=0, plain=False)
        llm.close()

    dead = LLMClient()  # nothing listens there: this one really can't be reached
    dead.cfg["base_url"] = "http://127.0.0.1:9"
    dead.http = httpx.Client(base_url="http://127.0.0.1:9/v1", timeout=httpx.Timeout(2, connect=2))
    with pytest.raises(LLMError) as err:
        dead.chat_json(*ask[1:], ask[0])
    assert str(err.value).startswith("Can't reach vLLM at http://127.0.0.1:9")
    dead.close()


def test_cut_off_reply_retried_with_more_tokens(client, fake_services):
    from app import prompts
    from app.llm_client import SHORTER, BadReply, LLMClient
    cut = fake_services.vllm.state.cut
    llm = LLMClient()
    try:
        cut.update(left=1, seen=[])
        res, _ = llm.chat_json(prompts.TRIAGE_SYSTEM, "Location: app.py:7-7", prompts.TRIAGE_SCHEMA, "triage")
        assert res["verdict"] == "true_positive"
        assert [t for t, _ in cut["seen"]] == [4096, 8192] and cut["seen"][1][1].endswith(SHORTER)
        cut.update(left=2, seen=[])
        with pytest.raises(BadReply, match="cut off at 8192 tokens"):
            llm.chat_json(prompts.TRIAGE_SYSTEM, "Location: app.py:7-7", prompts.TRIAGE_SCHEMA, "triage")
    finally:
        cut.update(left=0, seen=[])
        llm.close()


def test_one_unreadable_vote_does_not_fail_the_finding(client, fake_services, monkeypatch):
    from app.analyzer import JobRunner
    from app.llm_client import BadReply
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()

    def fail(system, user, n):
        if "triaging" in system and "app.py:17" in user and n == 1:
            raise BadReply("Model reply wasn't valid JSON: Unterminated string starting at: line 7 column 16")
    _count_calls(monkeypatch, fail)
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    low = client.get(f"/api/jobs/{job_id}").json()["findings"][1]
    assert low["status"] == "done" and low["verdict"] == "false_positive"
    assert len(low["votes"]) == 2 and low["confidence"] == round(0.8 * 2 / 3, 3)
    assert low["reasoning"].startswith("1 of the model's 3 triage runs returned an unreadable reply")


def test_retry_failed_findings(client, fake_services, monkeypatch):
    """Only the failed findings run again, in the same analysis; finished ones are kept as they are."""
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, SessionLocal
    from app.llm_client import LLMError
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    broken = {"on": True}

    def fail(system, user, n):
        if broken["on"] and "app.py:17" in user:
            raise LLMError("vLLM returned 500: out of memory")
    calls = _count_calls(monkeypatch, fail)
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    high, low = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert high["status"] == "done" and low["status"] == "error" and "out of memory" in low["error"]
    assert 'id="retry-failed"' in client.get(f"/jobs/{job_id}").text

    with SessionLocal() as db:  # not while it runs
        db.get(AnalysisJob, job_id).status = "running"
        db.commit()
    assert client.post(f"/api/jobs/{job_id}/retry-failed", headers=h).status_code == 409
    with SessionLocal() as db:
        db.get(AnalysisJob, job_id).status = "done"
        db.commit()
    assert client.post(f"/api/jobs/{job_id}/retry-failed").status_code == 403  # CSRF
    r = client.post(f"/api/jobs/{job_id}/retry-failed", headers=h).json()
    assert r == {"status": "queued", "retried": 1}

    broken["on"] = False
    calls.clear()
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done"
    high2, low2 = job["findings"]
    assert high2 == high  # untouched
    assert low2["status"] == "done" and low2["verdict"] == "false_positive" and low2["error"] is None
    assert calls == [("triage", "low")] * 3
    assert client.post(f"/api/jobs/{job_id}/retry-failed", headers=h).status_code == 409  # nothing left to retry


def test_analyze_selected_findings(client, fake_services, monkeypatch):
    """Picked skipped or failed findings are analyzed within the same analysis; the rest stays as it was."""
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, SessionLocal
    from app.llm_client import LLMError
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    calls = _count_calls(monkeypatch)

    # The low finding is skipped: only high severity was picked.
    job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                                        "sha": fake_services.SHA, "severities": ["high"]}).json()["id"]
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    high, low = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert high["status"] == "done" and low["status"] == "skipped" and low["reasoning"].startswith("Skipped")
    url = f"/api/jobs/{job_id}/analyze-findings"

    with SessionLocal() as db:  # not while it runs
        db.get(AnalysisJob, job_id).status = "running"
        db.commit()
    assert client.post(url, headers=h, json={"finding_ids": [low["id"]]}).status_code == 409
    with SessionLocal() as db:
        db.get(AnalysisJob, job_id).status = "done"
        db.commit()
    assert client.post(url, json={"finding_ids": [low["id"]]}).status_code == 403  # CSRF
    assert client.post(url, headers=h, json={"finding_ids": []}).status_code == 422
    assert client.post(url, headers=h, json={"finding_ids": [999999]}).status_code == 400  # not in this analysis
    assert client.post(url, headers=h, json={"finding_ids": [high["id"]]}).status_code == 409  # already analyzed
    assert client.post(url, headers=h, json={"finding_ids": [low["id"]]}).json() == {"status": "queued", "queued": 1}
    low_q = client.get(f"/api/jobs/{job_id}").json()["findings"][1]
    assert low_q["status"] == "pending" and low_q["reasoning"] == ""
    assert low_q["actions"][-1]["type"] == "analysis requested (was skipped)"

    calls.clear()
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done"
    high2, low2 = job["findings"]
    assert high2 == high  # untouched
    assert low2["status"] == "done" and low2["verdict"] and not low2["reasoning"].startswith("Skipped")
    assert calls and all(c[1] == "low" for c in calls)

    # A finding that failed (vLLM unreachable) is picked and analyzed again on its own.
    _forget_results()
    broken = {"on": True}

    def fail(system, user, n):
        if broken["on"] and "app.py:17" in user:
            raise LLMError("Can't reach vLLM: timed out")
    calls = _count_calls(monkeypatch, fail)
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    high, low = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert high["status"] == "done" and low["status"] == "error" and "timed out" in low["error"]
    broken["on"] = False
    calls.clear()
    r = client.post(f"/api/jobs/{job_id}/analyze-findings", headers=h, json={"finding_ids": [low["id"]]}).json()
    assert r == {"status": "queued", "queued": 1}
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    high2, low2 = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert high2 == high
    assert low2["status"] == "done" and low2["error"] is None and low2["verdict"]
    assert calls == [("triage", "low")] * 3


def _split_low_vote(monkeypatch):
    """The first triage run of the low finding says it is real, so its runs disagree; returns the model calls."""
    import threading
    from app.llm_client import LLMClient
    real, calls, lock, seen = LLMClient.chat_json, [], threading.Lock(), {"low": 0}

    def chat(self, system, user, *a, **kw):
        res, raw = real(self, system, user, *a, **kw)
        with lock:
            calls.append(("triage" if "triaging" in system else "fix", "app.py:17" in user and "low" or "high"))
            if calls[-1] == ("triage", "low"):
                seen["low"] += 1
                if seen["low"] == 1:
                    res = {**res, "verdict": "true_positive", "confidence": 0.6,
                           "reasoning": "The value could come from the request."}
        return res, raw
    monkeypatch.setattr(LLMClient, "chat_json", chat)
    return calls


def test_needs_review_confirmed_as_real(client, fake_services, monkeypatch):
    """A reviewer sees every run's argument, confirms the finding as real, and only its fix is written."""
    from app.analyzer import JobRunner
    from app.db import AnalysisJob, SessionLocal
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    calls = _split_low_vote(monkeypatch)
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    high, low = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert low["verdict"] == "needs_review" and low["fix"] is None and low["reviewed"] is None
    assert sorted(v["verdict"] for v in low["votes"]) == ["false_positive", "false_positive", "true_positive"]
    assert all(v["reasoning"] and v["source"] and v["sink"] for v in low["votes"])

    assert client.post(f"/api/findings/{low['id']}/confirm").status_code == 403  # CSRF
    assert client.post(f"/api/findings/{high['id']}/confirm", headers=h).status_code == 409  # already real
    with SessionLocal() as db:  # not while it runs
        db.get(AnalysisJob, job_id).status = "running"
        db.commit()
    assert client.post(f"/api/findings/{low['id']}/confirm", headers=h).status_code == 409
    with SessionLocal() as db:
        db.get(AnalysisJob, job_id).status = "done"
        db.commit()
    assert client.post(f"/api/findings/{low['id']}/confirm", headers=h).json() == {"status": "queued"}
    queued = client.get(f"/api/jobs/{job_id}").json()["findings"][1]
    assert queued["status"] == "pending" and queued["verdict"] == "true_positive"
    assert queued["reviewed"]["by"] == "alice" and queued["reviewed"]["from_verdict"] == "needs_review"

    calls.clear()
    assert _claim_next() == job_id
    JobRunner(job_id).run()
    job = client.get(f"/api/jobs/{job_id}").json()
    assert job["status"] == "done"
    high2, low2 = job["findings"]
    assert high2 == high
    assert calls and set(calls) == {("fix", "low")}  # no triage again (a failed validation retries the fix)
    assert low2["status"] == "done" and low2["verdict"] == "true_positive" and low2["error"] is None
    assert "(name,)" in low2["diff"] and low2["validation_status"]
    assert low2["votes"] == low["votes"] and low2["reasoning"] == low["reasoning"]
    assert client.post(f"/api/findings/{low['id']}/confirm", headers=h).status_code == 409  # settled

    iid = client.post(f"/api/findings/{low['id']}/note", headers=h).json()["issue_iid"]
    note = next(i for i in fake_services.gitlab.state["issues"] if i["iid"] == iid)["notes"][-1]
    assert note.startswith("**Real vulnerability: confirmed by alice after the automated triage needed review**")


def test_needs_review_marked_false_positive(client, fake_services, monkeypatch):
    """Marking a Needs review finding as a false positive dismisses it in GitLab, and a later scan copies the decision."""
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    _split_low_vote(monkeypatch)
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    high, low = client.get(f"/api/jobs/{job_id}").json()["findings"]
    assert low["verdict"] == "needs_review"
    assert client.post(f"/api/findings/{high['id']}/false-positive", headers=h).status_code == 409
    gid = "gid://gitlab/Vulnerability/42"
    with SessionLocal() as db:
        db.get(Finding, low["id"]).vulnerability_gid = gid
        db.commit()
    fake_services.gitlab.state["dismissed"] = []
    r = client.post(f"/api/findings/{low['id']}/false-positive", headers=h).json()
    assert r == {"ok": True, "dismissed": True}
    assert [d["id"] for d in fake_services.gitlab.state["dismissed"]] == [gid]
    low = client.get(f"/api/jobs/{job_id}").json()["findings"][1]
    assert low["verdict"] == "false_positive" and low["reviewed"]["from_verdict"] == "needs_review"
    assert low["actions"][-1]["type"] == "marked as false positive and dismissed in GitLab"

    later = _new_job(client, h, fake_services)  # same code: copies the reviewed verdict
    JobRunner(later).run()
    copy = client.get(f"/api/jobs/{later}").json()["findings"][1]
    assert copy["copied_from"]["finding"] == low["id"]
    assert copy["verdict"] == "false_positive" and copy["reviewed"]["by"] == "alice"


def test_shared_analysis_is_read_only(client, fake_services):
    """Other users who are Developer or higher on the project can view an analysis and export it, but not act on it."""
    from app import main
    from app.analyzer import JobRunner
    from app.main import app
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    job_id = _new_job(client, h, fake_services)
    JobRunner(job_id).run()
    findings = client.get(f"/api/jobs/{job_id}").json()["findings"]
    real = next(f for f in findings if f["verdict"] == "true_positive")
    token = csrf(client, "/admin")
    client.post("/admin/users", data={"username": "dave", "password": "dave's long password", "csrf": token})

    with TestClient(app) as dave:
        dave.post("/login", data={"username": "dave", "password": "dave's long password", "csrf": csrf(dave, "/login")})
        assert "Connect GitLab" in dave.get("/history?scope=shared").text
        dave.post("/settings/token", data={"token": fake_services.BOB_TOKEN, "token_type": "access_token",
                                           "csrf": csrf(dave, "/settings")})
        dh = {"X-CSRF-Token": csrf(dave, "/")}
        assert f"/jobs/{job_id}\"" not in dave.get("/history").text  # Mine: only dave's own
        shared = dave.get("/history?scope=shared").text
        assert f"/jobs/{job_id}\"" in shared and "alice" in shared
        from app.db import SessionLocal, User
        with SessionLocal() as db:  # with a name (from Windows or GitLab sign-in), the name is shown, not the login
            db.query(User).filter(User.username == "alice").update({"display_name": "Alice Example"})
            db.commit()
        try:
            assert '<td title="alice">Alice Example</td>' in dave.get("/history?scope=shared").text
            assert "started by Alice Example" in dave.get(f"/jobs/{job_id}").text
        finally:
            with SessionLocal() as db:
                db.query(User).filter(User.username == "alice").update({"display_name": None})
                db.commit()
        everyone = dave.get("/history?scope=all").text  # not an admin: back to Mine
        assert 'aria-current="page">Mine' in everyone and "?scope=all" not in everyone
        page = dave.get(f"/jobs/{job_id}")
        assert page.status_code == 200 and "Read-only:" in page.text and 'data-can-act="0"' in page.text
        assert dave.get(f"/api/jobs/{job_id}").json()["can_act"] is False
        assert dave.get(f"/jobs/{job_id}/report.xlsx").status_code == 200
        picked = dave.get("/api/projects/1/commits", params={"ref": "feature/login"}).json()[0]["job"]
        assert picked and picked["by"] in ("alice", "dave")

        notes = sum(len(i["notes"]) for i in fake_services.gitlab.state["issues"])
        for path in (f"/api/findings/{real['id']}/note", f"/api/findings/{real['id']}/mr",
                     f"/api/findings/{real['id']}/dismiss", f"/api/jobs/{job_id}/cancel",
                     f"/api/jobs/{job_id}/retry-failed"):
            r = dave.post(path, headers=dh)
            assert r.status_code == 403 and "Only alice can act" in r.json()["detail"], path
        r = dave.post(f"/api/jobs/{job_id}/analyze-findings", headers=dh, json={"finding_ids": [real["id"]]})
        assert r.status_code == 403 and "Only alice can act" in r.json()["detail"]
        assert sum(len(i["notes"]) for i in fake_services.gitlab.state["issues"]) == notes

        # Run again starts dave's own analysis, which he can act on and an admin (alice) can only view.
        own = dave.post(f"/api/jobs/{job_id}/rerun", headers=dh).json()["id"]
        assert own != job_id and dave.get(f"/api/jobs/{own}").json()["can_act"] is True
        assert client.get(f"/api/jobs/{own}").json()["can_act"] is False
        r = client.post(f"/api/jobs/{own}/cancel", headers=h)
        assert r.status_code == 403 and "Only dave can act" in r.json()["detail"]
        assert dave.post(f"/api/jobs/{own}/cancel", headers=dh).json()["status"] == "cancelled"
        assert f"/jobs/{own}\"" in client.get("/history?scope=all").text

        # Below Developer in GitLab: the analysis is hidden, as GitLab hides the project's vulnerabilities.
        fake_services.ACCESS[fake_services.BOB_TOKEN] = 20
        main._access.clear()
        try:
            assert dave.get(f"/api/jobs/{job_id}").status_code == 404
            assert dave.get(f"/jobs/{job_id}/report.xlsx").status_code == 404
            assert f"/jobs/{job_id}\"" not in dave.get("/history?scope=shared").text
            assert dave.post(f"/api/findings/{real['id']}/note", headers=dh).status_code == 404
            picked = dave.get("/api/projects/1/commits", params={"ref": "feature/login"}).json()[0]["job"]
            assert picked is None or picked["by"] == "dave"  # only his own analyses are shown
        finally:
            fake_services.ACCESS[fake_services.BOB_TOKEN] = 30
            main._access.clear()


def test_thinking_mode_per_analysis(client, fake_services, monkeypatch):
    """Thinking is chosen per analysis and sent to vLLM. A new analysis copies earlier results from either mode; only
    the "Run with thinking on/off" comparison asks the model again."""
    from io import BytesIO
    from openpyxl import load_workbook
    from app.analyzer import JobRunner
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    _forget_results()
    sent = fake_services.vllm.state.thinking
    calls = _count_calls(monkeypatch)
    body = {"project_id": 1, "project_path": "grp/app", "branch": "feature/login", "sha": fake_services.SHA,
            "severities": ["high", "low"]}
    assert client.post("/api/jobs", headers=h, json={**body, "thinking": "maybe"}).status_code == 400

    sent.clear()
    off = client.post("/api/jobs", headers=h, json={**body, "thinking": "off"}).json()["id"]
    assert _claim_next() == off
    JobRunner(off).run()
    job = client.get(f"/api/jobs/{off}").json()
    assert job["thinking"] == "off" and sent and set(sent) == {False}
    for f in job["findings"]:
        assert f["status"] == "done" and f["duration_s"] > 0 and f["completion_tokens"] >= 120
    assert ">Off<" in client.get("/history").text and "Run with thinking on" in client.get(f"/jobs/{off}").text

    # A new analysis of the same commit with thinking on copies the results made with thinking off.
    calls.clear()
    cross = client.post("/api/jobs", headers=h, json={**body, "thinking": "on"}).json()["id"]
    assert _claim_next() == cross
    JobRunner(cross).run()
    job_cross = client.get(f"/api/jobs/{cross}").json()
    assert job_cross["thinking"] == "on" and calls == []
    assert all(f["copied_from"]["job"] == off and f["copied_from"]["thinking"] == "off" for f in job_cross["findings"])

    # The same commit with thinking on asks the model again, and the <think> block doesn't break the JSON.
    sent.clear(); calls.clear()
    on = client.post(f"/api/jobs/{off}/rerun", headers=h, json={"thinking": "on"}).json()["id"]
    assert _claim_next() == on
    JobRunner(on).run()
    job_on = client.get(f"/api/jobs/{on}").json()
    assert job_on["thinking"] == "on" and calls and set(sent) == {True}
    assert all(f["copied_from"] is None and f["verdict"] for f in job_on["findings"])  # not from `cross` either
    assert all(f["completion_tokens"] > g["completion_tokens"] for f, g in zip(job_on["findings"], job["findings"]))

    # Run again keeps the mode and copies from the analysis made with it: no model calls, no model time.
    calls.clear()
    again = client.post(f"/api/jobs/{on}/rerun", headers=h).json()["id"]
    assert _claim_next() == again
    JobRunner(again).run()
    copied = client.get(f"/api/jobs/{again}").json()
    assert copied["thinking"] == "on" and calls == []
    assert all(f["copied_from"]["job"] == on and f["completion_tokens"] is None for f in copied["findings"])
    from app.db import AnalysisJob, SessionLocal
    with SessionLocal() as db:
        assert [bool(db.get(AnalysisJob, i).compare) for i in (off, cross, on, again)] == [False, False, True, False]

    ws = load_workbook(BytesIO(client.get(f"/jobs/{off}/report.xlsx").content))
    summary = {r[1].value: r[2].value for r in ws["Summary"].iter_rows(min_row=1) if r[1].value}
    assert summary["Model thinking"] == "Off" and "per analyzed finding (2)" in summary["Analysis time"]
    head = [c.value for c in ws["Findings"][1]]
    row = [c.value for c in ws["Findings"][2]]
    assert head[3] == "Confidence" and isinstance(row[3], float)
    # The report rounds to 0.1 s; against the fake model a finding can take only a few hundredths of a second.
    assert row[head.index("Analysis time (s)")] in {round(f["duration_s"], 1) for f in job["findings"]}
    assert row[head.index("Tokens generated")] >= 120
    copied_ws = load_workbook(BytesIO(client.get(f"/jobs/{again}/report.xlsx").content))["Findings"]
    assert copied_ws.cell(2, head.index("Analysis time (s)") + 1).value in (None, "")


def test_code_budget_per_analysis(client, fake_services, monkeypatch):
    """The Admin code budget limits the code per finding, is kept per analysis, and copies stay within one budget."""
    from io import BytesIO
    from openpyxl import load_workbook
    from app.analyzer import JobRunner
    from app.llm_client import llm_config
    from app.worker import _claim_next
    h = {"X-CSRF-Token": csrf(client, "/")}
    token = csrf(client, "/admin")
    cfg = llm_config()

    def set_budget(n):
        r = client.post("/admin/llm", data={"base_url": cfg["base_url"], "model": cfg["model"], "timeout_s": "120",
                                            "structured_output": "1", "context_budget": str(n), "csrf": token})
        assert "Model settings saved" in r.text

    def run(job_id):
        assert _claim_next() == job_id
        JobRunner(job_id).run()
        return client.get(f"/api/jobs/{job_id}").json()

    _forget_results()
    calls = _count_calls(monkeypatch)
    body = {"project_id": 1, "project_path": "grp/app", "branch": "feature/login", "sha": fake_services.SHA,
            "severities": ["high", "low"]}
    set_budget(4000)
    small = client.post("/api/jobs", headers=h, json=body).json()["id"]
    job = run(small)
    assert all(f["status"] == "done" and 0 < f["context_tokens"] <= 4000 for f in job["findings"])
    assert "up to 4,000 tokens" in client.get(f"/jobs/{small}").text and ">4K<" in client.get("/history").text
    ws = load_workbook(BytesIO(client.get(f"/jobs/{small}/report.xlsx").content))["Summary"]
    assert {r[1].value: r[2].value for r in ws.iter_rows() if r[1].value}["Code per finding"] == "up to 4,000 tokens"

    # Another budget asks the model again (here the code fits both budgets, so drop the exact-prompt cache too);
    # Run again with the same budget copies.
    set_budget(50000)
    from sqlalchemy import update
    from app.db import Finding, SessionLocal
    with SessionLocal() as db:
        db.execute(update(Finding).values(cache_key=""))
        db.commit()
    calls.clear()
    big = client.post(f"/api/jobs/{small}/rerun", headers=h).json()["id"]
    job = run(big)
    assert calls and all(f["copied_from"] is None for f in job["findings"])
    calls.clear()
    again = client.post(f"/api/jobs/{big}/rerun", headers=h).json()["id"]
    job = run(again)
    assert calls == [] and all(f["copied_from"]["job"] == big for f in job["findings"])
    client.post("/admin/llm/reset", data={"csrf": token})


def test_code_fits_the_model_context(client, fake_services, monkeypatch):
    """The code per finding is cut so the prompt and the reply fit in the model's context: up front when vLLM reports
    its context length, and once more when vLLM still refuses the prompt as too long."""
    from app import analyzer
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    from app.llm_client import ContextTooLong, _context_error
    ctx = fake_services.vllm.state.context
    h = {"X-CSRF-Token": csrf(client, "/")}

    err = _context_error(400, "This model's maximum context length is 262144 tokens. However, you requested 30000 "
                              "output tokens and your prompt contains at least 232145 tokens, for a total of ...")
    assert isinstance(err, ContextTooLong) and (err.limit, err.reply_tokens, err.prompt_tokens) == (262144, 30000, 232145)
    err = _context_error(400, "This model's maximum context length is 32768 tokens. However, you requested 40000 "
                              "tokens (32000 in the messages, 8000 in the completion).")
    assert isinstance(err, ContextTooLong) and (err.limit, err.reply_tokens, err.prompt_tokens) == (32768, 8000, 32000)
    assert not isinstance(_context_error(400, "bad schema"), ContextTooLong)

    def run():
        _forget_results()
        job_id = _new_job(client, h, fake_services)
        JobRunner(job_id).run()
        with SessionLocal() as db:
            return [(f.status, f.error, f.context_tokens, f.llm_log) for f in
                    db.query(Finding).filter(Finding.job_id == job_id)]

    try:
        # vLLM reports 18692 tokens: 8192 of reply, 6000 of prompt and 3000 × 1.5 of code
        ctx.update(limit=18692, advertise=True)
        found = run()
        assert found and all(s == "done" and 0 < t <= 3000 for s, _, t, _ in found)
        assert all("Code limited to 3,000 tokens" in log[0]["note"] for *_, log in found)

        # vLLM doesn't report it, and refuses the first prompts: they're sent again with less code
        monkeypatch.setattr(analyzer, "MIN_CODE_TOKENS", 1)
        # (a 100000-token model that doesn't say so; the refusals report a prompt that would fit if its code were cut
        # to what this small project has, so the retry keeps all of it and answers)
        ctx.update(limit=100000, advertise=False, too_long=3, prompt_tokens=(100000 - 8192 - 6000) // 2)
        found = run()
        assert all(s == "done" for s, *_ in found)
        assert any("Code limited" in (log[0].get("note") or "") for *_, log in found)  # the refused one(s)

        ctx.update(limit=0, too_long=99)  # never fits: the finding fails and says what to change
        found = run()
        assert found and all(s == "error" and "doesn't fit in the model's context" in e and "Code per finding" in e
                             for s, e, *_ in found)
    finally:
        ctx.update(limit=0, advertise=False, too_long=0, prompt_tokens=0)


# ---------------------------------------------------------------- Sign in with GitLab
def _gitlab_signin(fs, account: str, c=None):
    """Signs `account` in through the fake GitLab; returns (client, callback response)."""
    from urllib.parse import parse_qs, urlparse
    from app.config import settings
    from app.main import app
    c = c or TestClient(app)
    r = c.get("/login/gitlab", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith(settings.gitlab_url + "/oauth/authorize?")
    params = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
    code = fs.authorize(params, account)
    return c, c.get("/login/gitlab/callback", params={"code": code, "state": params["state"]}, follow_redirects=False)


def _user(username):
    from sqlalchemy import select
    from app.db import SessionLocal, User
    with SessionLocal() as db:
        return db.scalar(select(User).where(User.username == username))


def test_gitlab_signin_setup(client, fake_services):
    from app.main import app
    anon = TestClient(app)
    assert "Sign in with GitLab" not in anon.get("/login").text
    assert anon.get("/login/gitlab", follow_redirects=False).status_code == 404
    token = csrf(client, "/admin/gitlab")
    page = client.get("/admin/gitlab").text
    assert "GitLab sign-in" in page and "http://testserver/login/gitlab/callback" in page
    r = client.post("/admin/gitlab-signin", data={"enabled": "1", "app_id": "app-id-123", "csrf": token})
    assert "Enter the Application ID and secret" in r.text
    r = client.post("/admin/gitlab-signin", data={"enabled": "1", "app_id": "app-id-123", "app_url": "not a url",
                                                  "secret": "gloas-secret-456", "csrf": token})
    assert "app address must look like" in r.text
    r = client.post("/admin/gitlab-signin", data={"enabled": "1", "app_id": "app-id-123",
                                                  "secret": "gloas-secret-456", "csrf": token})
    assert "GitLab sign-in is on" in r.text and "gloas-secret-456" not in r.text
    assert "A secret is saved" in r.text
    r = client.post("/admin/gitlab-signin", data={"enabled": "1", "app_id": "app-id-123", "csrf": token})
    assert "GitLab sign-in is on" in r.text  # a blank secret keeps the saved one
    assert "Sign in with GitLab" in anon.get("/login").text


def test_gitlab_signin_flow(client, fake_services):
    from app.analyzer import JobRunner
    from app.db import SessionLocal, User
    from app.security import hash_password
    from app.worker import _claim_next
    fs = fake_services
    c, r = _gitlab_signin(fs, "carol")
    assert r.status_code == 200 and 'http-equiv="refresh" content="0;url=/"' in r.text
    assert "vt_session" in r.headers.get("set-cookie", "")
    carol = _user("carol")
    assert carol.auth_source == "gitlab" and carol.gitlab_user_id == 3 and not carol.is_admin
    assert carol.display_name == "Carol Jones" and carol.gitlab_token_type == "oauth" and carol.gitlab_refresh_enc
    page = c.get("/settings").text
    assert "through <em>Sign in with GitLab</em>" in page and "GitLab account" in page
    # No token pasted, yet analyses work with the sign-in token.
    h = {"X-CSRF-Token": csrf(c, "/")}
    assert c.get("/api/projects").status_code == 200
    _forget_results()
    job = c.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                               "sha": fs.SHA, "severities": ["high"]}).json()["id"]
    assert _claim_next() == job
    JobRunner(job).run()
    assert c.get(f"/api/jobs/{job}").json()["status"] == "done"
    # The password form and password sign-in don't apply to GitLab accounts.
    r = c.post("/settings/password", data={"current": "x", "new": "y" * 12, "csrf": h["X-CSRF-Token"]})
    assert "You sign in with GitLab" in r.text
    anon = TestClient(client.app)
    r = anon.post("/login", data={"username": "carol", "password": "anything-at-all", "csrf": csrf(anon, "/login")})
    assert "Use Sign in with GitLab" in r.text
    # Signing in again reuses the profile.
    _gitlab_signin(fs, "carol")
    assert _user("carol").id == carol.id

    # A Windows profile with the same username is reused; a local account never is.
    with SessionLocal() as db:
        db.add(User(username="erin", password_hash="windows", auth_source="ldap"))
        db.add(User(username="localdup", password_hash=hash_password("a-long-password-1")))
        db.commit()
    erin_id = _user("erin").id
    _, r = _gitlab_signin(fs, "erin")
    erin = _user("erin")
    assert r.status_code == 200 and erin.id == erin_id and erin.auth_source == "ldap" and erin.gitlab_user_id == 5
    c2, r = _gitlab_signin(fs, "localdup")
    assert r.status_code == 400 and "local account with this username" in r.text
    assert _user("localdup").gitlab_user_id is None
    _, r = _gitlab_signin(fs, "frank")
    assert r.status_code == 400 and "account isn" in r.text and _user("frank") is None


def test_gitlab_signin_rejects_bad_state(client, fake_services):
    from urllib.parse import parse_qs, urlparse
    fs = fake_services
    c = TestClient(client.app)
    r = c.get("/login/gitlab", follow_redirects=False)
    params = {k: v[0] for k, v in parse_qs(urlparse(r.headers["location"]).query).items()}
    code = fs.authorize(params, "carol")
    r = c.get("/login/gitlab/callback", params={"code": code, "state": "forged"}, follow_redirects=False)
    assert r.status_code == 400 and "start here" in r.text
    other = TestClient(client.app)  # a browser that never started the sign-in
    r = other.get("/login/gitlab/callback", params={"code": code, "state": params["state"]}, follow_redirects=False)
    assert r.status_code == 400 and "start here" in r.text
    r = c.get("/login/gitlab/callback", params={"error": "access_denied", "error_description": "The user denied"},
              follow_redirects=False)
    assert r.status_code == 400 and "cancelled" in r.text


def test_gitlab_token_renewal(client, fake_services):
    from datetime import timedelta
    from app.analyzer import JobRunner
    from app.db import SessionLocal, User, utcnow
    from app.security import decrypt_token
    from app.worker import _claim_next
    fs = fake_services
    c, _ = _gitlab_signin(fs, "carol")
    uid = _user("carol").id

    def token():
        return decrypt_token(_user("carol").gitlab_token_enc)

    # About to expire: renewed before use.
    first = token()
    with SessionLocal() as db:
        db.get(User, uid).gitlab_token_expires_at = utcnow() + timedelta(minutes=1)
        db.commit()
    fs.oauth["token_calls"].clear()
    assert c.get("/api/projects").status_code == 200
    assert fs.oauth["token_calls"] == ["refresh_token"] and token() != first and first not in fs.USERS

    # Rejected mid-way (e.g. an analysis running for hours): renewed and the request repeated.
    h = {"X-CSRF-Token": csrf(c, "/")}
    _forget_results()
    job = c.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app", "branch": "feature/login",
                                               "sha": fs.SHA, "severities": ["high"]}).json()["id"]
    assert _claim_next() == job
    runner = JobRunner(job)
    fs.revoke(token())
    fs.oauth["token_calls"].clear()
    runner.run()
    assert c.get(f"/api/jobs/{job}").json()["status"] == "done" and fs.oauth["token_calls"] == ["refresh_token"]

    # Revoked in GitLab: the token is cleared and the user is asked to sign in again.
    fs.revoke(token())
    fs.oauth["refresh"].clear()
    r = c.get("/api/projects")
    assert r.status_code in (400, 401) and "sign in with GitLab again" in r.text
    assert _user("carol").gitlab_token_enc is None
    assert "Not connected" in c.get("/settings").text


def test_fix_mr_reads_older_records():
    from types import SimpleNamespace as NS
    from app.prompts import fix_mr
    old = NS(actions=[{"type": "fix merge request !12", "url": "u", "by": "bob", "at": "2026-01-02"}],
             status="done", copied_from=None, id=1)
    assert fix_mr(old)["mr_iid"] == 12 and fix_mr(old)["by"] == "bob"
    assert fix_mr(NS(actions=[], status="done", copied_from=None, id=2)) is None


def test_security_team_assignment(client, fake_services):
    """An admin picks a security team from a GitLab group; a post can assign the issue to all of them."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    from app.worker import _claim_next
    gl = fake_services.gitlab
    saved_issues = gl.state.get("issues", [])
    gl.state["issues"] = []
    h = {"X-CSRF-Token": csrf(client, "/")}

    def fresh_job():
        with SessionLocal() as db:
            db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # analyze again: nothing posted yet
            db.commit()
        job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                           "branch": "feature/login", "sha": fake_services.SHA,
                                                           "severities": ["high", "low"]}).json()["id"]
        assert _claim_next() == job_id
        JobRunner(job_id).run()
        return job_id, client.get(f"/api/jobs/{job_id}").json()["findings"]

    try:
        job_id, (real, fp) = fresh_job()
        r = client.post(f"/api/findings/{real['id']}/note", headers=h, json={"assign": "team"})
        assert r.status_code == 409 and "No security team is set" in r.json()["detail"] and not gl.state["issues"]
        assert 'id="assign-selected"' not in client.get(f"/jobs/{job_id}").text

        # The admin browses groups and members with their own GitLab token; blocked members aren't offered.
        page = client.get("/admin/security-team")
        assert page.status_code == 200 and "No security team is set" in page.text
        assert client.get("/api/admin/gitlab/groups?search=sec").json() == [
            {"id": 50, "path": "sec/team", "name": "Security / Team"}]
        members = client.get("/api/admin/gitlab/groups/50/members").json()
        assert [m["username"] for m in members] == ["sam", "tia", "uma"]
        token = csrf(client, "/admin/security-team")
        r = client.post("/admin/security-team", data={"csrf": token, "group_id": "50", "group_path": "sec/team",
                                                      "member": ["11", "12", "99"]})  # 99 isn't a member
        assert "Security team saved: 2 people." in r.text and "Sam Lee" in r.text and "Uma Roy" not in r.text
        page = client.get(f"/jobs/{job_id}").text
        assert 'data-team-size="2"' in page and 'id="assign-selected"' in page

        # New issue: every team member is assigned, not the poster.
        r = client.post(f"/api/findings/{real['id']}/note", headers=h, json={"assign": "team"}).json()
        assert r["created"] and r["where"].startswith("new issue #1 (assigned to the security team)")
        assert gl.state["issues"][0]["assignee_ids"] == [11, 12] and gl.state["issues"][0]["confidential"]
        # Posting without a choice still assigns the poster.
        r = client.post(f"/api/findings/{fp['id']}/note", headers=h).json()
        assert r["where"].startswith("new issue #2 (assigned to you)") and gl.state["issues"][1]["assignee_ids"] == [1]
        acts = client.get(f"/api/jobs/{job_id}").json()["findings"]
        assert acts[0]["actions"][-1]["assigned_to"] == "team" and acts[1]["actions"][-1]["assigned_to"] == "me"

        # Existing issue: the team is added to its assignees; one GitLab can't assign is named.
        fake_services.NO_ACCESS.add(12)
        _, (_, fp2) = fresh_job()
        r = client.post(f"/api/findings/{fp2['id']}/note", headers=h, json={"assign": "team"}).json()
        assert not r["created"] and r["issue_iid"] == 2
        assert r["where"].startswith("issue #2 (security team added as assignees)") and "@tia" in r["where"]
        assert gl.state["issue_edits"][-1] == (2, {"assignee_ids": [1, 11, 12]})
        assert gl.state["issues"][1]["assignee_ids"] == [1, 11]

        # Saving with no one ticked clears the team.
        r = client.post("/admin/security-team", data={"csrf": token, "group_id": "50", "group_path": "sec/team"})
        assert "Security team cleared" in r.text
        assert client.post(f"/api/findings/{fp2['id']}/note", headers=h, json={"assign": "team"}).status_code == 409
    finally:
        fake_services.NO_ACCESS.clear()
        gl.state["issues"] = saved_issues


def test_issue_created_from_vulnerability(client, fake_services):
    """A finding with a vulnerability record gets its issue created from the vulnerability, as GitLab's own
    "Create issue" button does; an older GitLab gets a plain issue linked as related."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    from app.worker import _claim_next
    gl = fake_services.gitlab
    saved_issues = gl.state.get("issues", [])
    gl.state["issues"], gl.state["vuln_links"] = [], []
    h = {"X-CSRF-Token": csrf(client, "/")}

    def fresh_job(gids):
        with SessionLocal() as db:
            db.execute(update(Finding).values(cache_key="", code_key="-", context_tokens=0))  # analyze again: nothing posted yet
            db.commit()
        job_id = client.post("/api/jobs", headers=h, json={"project_id": 1, "project_path": "grp/app",
                                                           "branch": "feature/login", "sha": fake_services.SHA,
                                                           "severities": ["high", "low"]}).json()["id"]
        assert _claim_next() == job_id
        JobRunner(job_id).run()
        findings = client.get(f"/api/jobs/{job_id}").json()["findings"]
        with SessionLocal() as db:
            for f, gid in zip(findings, gids):
                db.get(Finding, f["id"]).vulnerability_gid = gid
            db.commit()
        return findings

    try:
        real, fp = fresh_job(["gid://gitlab/Vulnerability/1111", "gid://gitlab/Vulnerability/2222"])
        r = client.post(f"/api/findings/{real['id']}/note", headers=h).json()
        assert r["created"] and r["where"] == "new issue #1 (assigned to you), created from vulnerability #1111"
        assert gl.state["vuln_links"] == [("gid://gitlab/Vulnerability/1111", 1, "created")]
        issue = gl.state["issues"][0]
        assert issue["confidential"] is True and issue["assignee_ids"] == [1]
        assert issue["title"].startswith("[High]") and f"vulntriage-finding: {real['uuid']}" in issue["description"]
        assert len(issue["notes"]) == 1 and len(gl.state["issues"]) == 1
        vuln_link = r"\[Vulnerability #1111\]\(http://[^/]+/grp/app/-/security/vulnerabilities/1111\)"
        assert re.match(rf"\| Vulnerability \| {vuln_link} \|", issue["description"].split("| --- | --- |\n", 1)[1])
        assert re.search(rf"Vulnerability: {vuln_link}", issue["notes"][0])

        # An older GitLab without the mutation: a plain issue, linked to the vulnerability as related.
        gl.state["old_gitlab"] = True
        r = client.post(f"/api/findings/{fp['id']}/note", headers=h).json()
        assert r["created"] and r["where"] == "new issue #2 (assigned to you), linked to vulnerability #2222"
        assert gl.state["vuln_links"][-1] == ("gid://gitlab/Vulnerability/2222", 2, "related")

        # A new analysis finds the issue through the vulnerability's links and only comments on it.
        real2, _ = fresh_job(["gid://gitlab/Vulnerability/1111", None])
        r = client.post(f"/api/findings/{real2['id']}/note", headers=h).json()
        assert not r["created"] and r["issue_iid"] == 1 and len(gl.state["issues"]) == 2
    finally:
        gl.state.pop("old_gitlab", None)
        gl.state["issues"] = saved_issues


def test_project_request_flow(client, fake_services, monkeypatch):
    """A developer requests a project; the project admins are emailed; one approves and the project is created with
    their token and `main` initialized; the requester is emailed the steps to push to a feature branch."""
    from sqlalchemy import update
    from app import mailer
    from app.db import SessionLocal, User
    from app.main import app
    sent = []
    monkeypatch.setattr(mailer, "BACKGROUND", False)
    monkeypatch.setattr(mailer, "_deliver", lambda cfg, msg: sent.append(msg))
    gl = fake_services.gitlab
    gl.state["created_projects"] = []

    def text(msg):
        return msg.get_body(("plain",)).get_content()

    def request_id(r):
        return int(r.headers["location"].split("?")[0].rsplit("/", 1)[1])

    # Admin › Email: validated, saved, tested.
    token = csrf(client, "/admin/email")
    assert "Mail server (SMTP)" in client.get("/admin/email").text
    r = client.post("/admin/email", data={"csrf": token, "host": "smtp.corp.test", "port": "25", "security": "none",
                                          "from_addr": "not-an-address"})
    assert "must be an email address" in r.text
    r = client.post("/admin/email", data={"csrf": token, "host": "smtp.corp.test", "port": "25", "security": "none",
                                          "from_addr": "securefix@corp.test", "password": "relay-secret",
                                          "app_url": "https://securefix.test"})
    assert "Email settings saved." in r.text and "relay-secret" not in r.text
    r = client.post("/admin/email/test", data={"csrf": token, "to": "ops@corp.test"})
    assert "Test email sent to ops@corp.test" in r.text and sent[-1]["To"] == "ops@corp.test"
    assert sent[-1]["From"] == "securefix@corp.test"

    client.post("/admin/users", data={"username": "rita", "password": "rita long password", "csrf": token})
    client.post("/admin/users", data={"username": "otto", "password": "otto long password", "csrf": token})
    with SessionLocal() as db:
        db.execute(update(User).where(User.username == "rita").values(email="rita@corp.test"))
        db.commit()

    with TestClient(app) as rita, TestClient(app) as otto:
        rita.post("/login", data={"username": "rita", "password": "rita long password", "csrf": csrf(rita, "/login")})
        rita.post("/settings/token", data={"token": fake_services.BOB_TOKEN, "token_type": "access_token",
                                           "csrf": csrf(rita, "/settings")})
        otto.post("/login", data={"username": "otto", "password": "otto long password", "csrf": csrf(otto, "/login")})
        rt = csrf(rita, "/projects/new")
        assert "No project admins are set" in rita.get("/projects/new").text
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Billing API"})
        assert "No project admins are set" in r.text

        # Admin › Project admins: alice's own GitLab account and sam; sam has no email anywhere.
        r = client.post("/admin/project-admins", data={"csrf": token, "group_id": "70", "group_path": "it/gitlab-admins",
                                                       "member": ["1", "11"]})
        assert "Project admins saved: 2 people." in r.text and "No email address was found for @sam" in r.text
        assert "alice@corp.test" in r.text
        assert rita.post("/admin/project-admins", data={"csrf": rt, "group_id": "70", "member": ["2"]}).status_code == 403

        # The request form: the user's groups, name checks, existing projects.
        assert [g["path"] for g in rita.get("/api/project-requests/groups?search=dev").json()] == ["dev/apps"]
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "-bad"})
        assert "starting with a letter, digit or underscore" in r.text
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "", "name": "Billing API"})
        assert "Pick the group" in r.text
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Billing API", "description": " "})
        assert "Describe what the project is for" in r.text
        assert 'name="description" rows="4" maxlength="2000" required' in r.text
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Existing", "description": "x"})
        assert "A project already exists at dev/apps/existing" in r.text
        gl.state["subgroups"] = [{"group_id": 60, "path": "tools"}]
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Tools", "description": "x"})
        assert "A sub-group already uses the address dev/apps/tools" in r.text

        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "  Billing   API ",
                                             "description": "Invoices"}, follow_redirects=False)
        assert r.status_code == 303
        rid = request_id(r)
        page = rita.get(r.headers["location"]).text
        assert "dev/apps/billing-api" in page and "Waiting for approval" in page and "project admins were emailed" in page
        assert f"/projects/requests/{rid}/approve" not in page and f"/projects/requests/{rid}/cancel" in page
        mail = sent[-1]
        assert mail["To"] == "alice@corp.test" and mail["Subject"] == "Project request: dev/apps/billing-api from rita"
        assert mail["Reply-To"] == "rita@corp.test"
        body, html = text(mail), mail.get_body(("html",)).get_content()
        for part in (body, html):  # who asked, where, what and why, with the decision links
            for want in ("rita", "rita@corp.test", "dev/apps", "Billing API", "dev/apps/billing-api", "Invoices",
                         f"https://securefix.test/projects/requests/{rid}?decide=approve#decide",
                         f"https://securefix.test/projects/requests/{rid}?decide=reject#decide"):
                assert want in part, want
        assert "Requested by" in html and ">Approve</a>" in html and ">Reject</a>" in html
        r = rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "billing-api", "description": "x"})
        assert f"dev/apps/billing-api was already requested (request #{rid}" in r.text

        # Only project admins decide; other people don't see the request.
        assert rita.post(f"/projects/requests/{rid}/approve", data={"csrf": rt}).status_code == 403
        assert rita.post(f"/projects/requests/{rid}/reject", data={"csrf": rt, "reason": "x"}).status_code == 403
        assert otto.get(f"/projects/requests/{rid}").status_code == 404
        assert "billing-api" not in otto.get("/projects/requests?scope=all").text
        home = client.get("/").text
        assert "sf-count" in home and "/projects/requests?scope=waiting" in home
        assert "dev/apps/billing-api" in client.get("/projects/requests?scope=waiting").text

        # GitLab refuses (the approver isn't Maintainer there): failed, the team is told, and it can be approved again.
        gl.state["create_forbidden"] = True
        try:
            r = client.post(f"/projects/requests/{rid}/approve", data={"csrf": token})
        finally:
            gl.state["create_forbidden"] = False
        assert "Maintainer or Owner role in dev/apps" in r.text and "Creating failed" in r.text
        assert sent[-1]["Subject"] == "Creating dev/apps/billing-api failed"
        assert "Try again: approve and create" in r.text

        r = client.post(f"/projects/requests/{rid}/approve", data={"csrf": token})
        assert "Project dev/apps/billing-api created. rita was emailed the steps" in r.text
        assert gl.state["created_projects"] == [{
            "namespace_id": 60, "name": "Billing API", "path": "billing-api", "description": "Invoices",
            "visibility": "private", "initialize_with_readme": True, "default_branch": "main"}]
        mail = sent[-1]
        assert mail["To"] == "rita@corp.test" and mail["Subject"] == "Approved: your project dev/apps/billing-api is ready"
        body = text(mail)
        for line in ("git clone http://gl/dev/apps/billing-api.git", "git checkout -b feature",
                     "git push -u origin feature", "git merge origin/main --allow-unrelated-histories",
                     "main is protected", "merge_request%5Bsource_branch%5D=feature"):
            assert line in body, line
        assert "git push -u origin feature" in mail.get_body(("html",)).get_content()
        page = rita.get(f"/projects/requests/{rid}").text
        assert "Push your code" in page and "git clone http://gl/dev/apps/billing-api.git" in page
        assert "git@gl:dev/apps/billing-api.git" in page
        r = client.post(f"/projects/requests/{rid}/approve", data={"csrf": token})
        assert "already created" in r.text and len(gl.state["created_projects"]) == 1

        # Reject needs a reason, which the requester is emailed.
        rid2 = request_id(rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Scratch",
                                                           "description": "Tryouts"}, follow_redirects=False))
        page = client.get(f"/projects/requests/{rid2}?decide=reject").text
        assert 'id="decide-banner"' in page and "Remarks for rejecting" in page
        r = client.post(f"/projects/requests/{rid2}/reject", data={"csrf": token, "reason": " "})
        assert "Add remarks" in r.text
        r = client.post(f"/projects/requests/{rid2}/reject", data={"csrf": token, "reason": "Use the shared repo"})
        assert "Request rejected. rita was emailed." in r.text
        assert sent[-1]["Subject"] == "Rejected: project request dev/apps/scratch"
        assert "Use the shared repo" in text(sent[-1]) and "Remarks" in text(sent[-1])
        assert "Use the shared repo" in sent[-1].get_body(("html",)).get_content()
        page = client.get(f"/projects/requests/{rid2}?decide=approve").text
        assert "already rejected by alice, so there is nothing to decide" in page and 'id="approve-btn"' not in page
        assert "already rejected" in client.post(f"/projects/requests/{rid2}/approve", data={"csrf": token}).text

        # Approving checks again that the name and address are free: a project made in GitLab meanwhile (same name in
        # another case, or the same path) blocks it, the request keeps waiting, and nothing is created or emailed.
        rid4 = request_id(rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Ledger",
                                                           "description": "Bookkeeping"}, follow_redirects=False))
        before = (len(sent), len(gl.state["created_projects"]))
        gl.state["group_projects"] = [{"group_id": 60, "name": "LEDGER", "path": "ledger-old"}]
        page = client.get(f"/projects/requests/{rid4}?decide=approve").text
        assert 'id="duplicate-warning"' in page and 'A project named &#34;LEDGER&#34; already exists in dev/apps' in page
        assert re.search(r'id="approve-btn" disabled', page)
        r = client.post(f"/projects/requests/{rid4}/approve", data={"csrf": token})
        assert 'Not created: A project named &#34;LEDGER&#34; already exists' in r.text and "Waiting for approval" in r.text
        gl.state["group_projects"] = [{"group_id": 60, "name": "Old books", "path": "ledger"}]
        r = client.post(f"/projects/requests/{rid4}/approve", data={"csrf": token})
        assert "Not created: A project already exists at dev/apps/ledger." in r.text
        assert (len(sent), len(gl.state["created_projects"])) == before
        gl.state["group_projects"] = []
        page = client.get(f"/projects/requests/{rid4}?decide=approve").text
        assert 'id="duplicate-warning"' not in page and re.search(r'id="approve-btn" autofocus', page)
        assert 'id="decide-banner"' not in rita.get(f"/projects/requests/{rid4}?decide=approve").text

        # An email link opened while signed out (or from webmail, without the SameSite=Strict session cookie):
        # a same-site hop to /resume, sign-in, then back to the link. Only paths in this app are followed.
        with TestClient(app) as anon:
            link = f"/projects/requests/{rid4}?decide=approve"
            r = anon.get(link, follow_redirects=False)
            assert r.status_code == 200 and 'url=/resume' in r.text and anon.cookies.get("vt_next").strip('"') == link
            r = anon.get("/resume", follow_redirects=False)
            assert r.status_code == 303 and r.headers["location"] == "/login"
            r = anon.post("/login", data={"username": "rita", "password": "rita long password",
                                          "csrf": csrf(anon, "/login")}, follow_redirects=False)
            assert r.headers["location"] == link and not anon.cookies.get("vt_next")
            assert anon.get("/resume", follow_redirects=False).headers["location"] == "/"
        for bad in ("//evil.test/x", "/\\evil.test", "https://evil.test/"):
            with TestClient(app) as anon:
                anon.cookies.set("vt_next", bad)
                r = anon.post("/login", data={"username": "rita", "password": "rita long password",
                                              "csrf": csrf(anon, "/login")}, follow_redirects=False)
                assert r.headers["location"] == "/", bad

        # The requester can cancel a pending request; no one else can.
        rid3 = request_id(rita.post("/projects/new", data={"csrf": rt, "group_id": "60", "name": "Temp",
                                                           "description": "Short-lived"}, follow_redirects=False))
        assert client.post(f"/projects/requests/{rid3}/cancel", data={"csrf": token}).status_code == 403
        assert "Request cancelled." in rita.post(f"/projects/requests/{rid3}/cancel", data={"csrf": rt}).text
        mine = rita.get("/projects/requests").text
        assert all(p in mine for p in ("dev/apps/billing-api", "dev/apps/scratch", "dev/apps/temp"))


def test_project_path_rules():
    from app.project_requests import check_name, slugify
    assert slugify("  Billing   API ") == "billing-api"
    assert slugify("My.Project__v2") == "my.project_v2"
    assert slugify("Tools.git") == "tools"
    assert slugify("Tools.git.atom") == "tools"
    assert check_name("Billing API") is None and check_name("_internal") is None
    assert check_name("") and check_name("-x") and check_name("!!!")


def test_history_search_and_pages(client):
    """History filters by any part of the project path (% and _ are literal) and shows 25 analyses a page."""
    from app.db import AnalysisJob, SessionLocal, User
    with SessionLocal() as db:
        me = db.query(User).filter(User.is_admin.is_(True)).order_by(User.id).first()
        db.add_all([AnalysisJob(user_id=me.id, project_id=4242, project_path="ops/pager_duty", branch="main",
                                sha="c" * 40, default_branch="main", severities=["high"], status="done")
                    for _ in range(30)])
        db.commit()
    page = client.get("/history", params={"project": "pager_d"}).text
    assert "1–25 of 30 analyses matching “pager_d”" in page and "Page 1 of 2" in page
    assert page.count("<td>ops/pager_duty</td>") == 25 and 'href="/history?project=pager_d&amp;page=2"' in page
    page = client.get("/history", params={"project": "pager_d", "page": 2}).text
    assert "26–30 of 30" in page and page.count("<td>ops/pager_duty</td>") == 5 and 'rel="prev"' in page
    assert "Page 2 of 2" in client.get("/history", params={"project": "pager_d", "page": 99}).text
    assert "No analyses of a project matching" in client.get("/history", params={"project": "pager%d"}).text
    assert '<option value="ops/pager_duty">' in client.get("/history").text
    everyone = client.get("/history", params={"scope": "all", "project": "PAGER"}).text
    assert "of 30 analyses" in everyone and 'name="scope" value="all"' in everyone


def test_findings_page_across_analyses(client, fake_services):
    """Home's Real / Need review cards open a list of those findings across analyses: each vulnerability once, from
    its latest analysis, To do until something is done about it in GitLab, then Handled; Open shows it in its analysis."""
    from sqlalchemy import update
    from app.analyzer import JobRunner
    from app.db import Finding, SessionLocal
    h = {"X-CSRF-Token": csrf(client, "/")}
    with SessionLocal() as db:  # earlier tests posted these vulnerabilities; start with nothing done
        db.execute(update(Finding).values(actions=[]))
        db.commit()
    first = _new_job(client, h, fake_services)
    JobRunner(first).run()
    second = _new_job(client, h, fake_services)
    JobRunner(second).run()
    real = next(f for f in client.get(f"/api/jobs/{second}").json()["findings"] if f["verdict"] == "true_positive")

    page = client.get("/findings").text
    assert page.count("<tr>") == 2  # header and the one real vulnerability, though several analyses found it
    assert f"/jobs/{second}?finding={real['id']}&amp;back=%2Ffindings" in page and "To do (1)" in page
    home = client.get("/").text
    assert 'href="/findings"' in home and "1 to do" in home and 'href="/findings?verdict=needs_review"' in home

    opened = client.get(f"/jobs/{second}", params={"finding": real["id"], "back": "/findings"}).text
    assert '<a href="/findings">‹ Back to Real vulnerabilities</a>' in opened
    assert "Back to" not in client.get(f"/jobs/{second}", params={"back": "https://evil.example/"}).text

    assert client.post(f"/api/findings/{real['id']}/note", headers=h).status_code == 200
    page = client.get("/findings").text
    assert "Nothing to do" in page and "To do (0)" in page and "Handled (1)" in page
    handled = client.get("/findings", params={"state": "handled"}).text
    assert handled.count("<tr>") == 2 and re.search(r">Issue #\d+ ↗</a>", handled)

    review = client.get("/findings", params={"verdict": "needs_review", "state": "all"}).text
    assert real["title"] not in review
    assert "No real vulnerabilities here in a project matching" in client.get(
        "/findings", params={"state": "all", "project": "no-such-project"}).text
    everyone = client.get("/findings", params={"scope": "all", "state": "all"}).text  # an administrator
    assert 'aria-current="page">Everyone' in everyone and "<th>By</th>" in everyone and real["title"] in everyone
