"""Minimal fake GitLab and vLLM servers for offline end-to-end tests."""
import asyncio
import base64
import hashlib
import json
import secrets

from fastapi import FastAPI, Form, Request
from fastapi.responses import JSONResponse, StreamingResponse

TOKEN = "glpat-test-token-1234"
BOB_TOKEN = "glpat-bob-token-5678"
USERS = {TOKEN: {"id": 1, "username": "alice"}, BOB_TOKEN: {"id": 2, "username": "bob"}}
ACCESS = {TOKEN: 40, BOB_TOKEN: 30}  # role on project 1 per token (30 = Developer); tests may change it
# GitLab accounts that can "Sign in with GitLab" (they get OAuth tokens from /oauth/token).
ACCOUNTS = {"carol": {"id": 3, "username": "carol", "name": "Carol Jones", "email": "carol@corp.test", "state": "active"},
            "erin": {"id": 5, "username": "erin", "name": "Erin Wu", "email": "erin@corp.test", "state": "active"},
            "localdup": {"id": 6, "username": "localdup", "name": "Not the local account", "state": "active"},
            "frank": {"id": 7, "username": "frank", "name": "Frank", "state": "blocked"}}
OAUTH_APP = {"id": "app-id-123", "secret": "gloas-secret-456"}
SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
REPORT = {
    "version": "15.0.0",
    "scan": {"analyzer": {"name": "GitLab Advanced SAST"}},
    "vulnerabilities": [
        {"id": "rep-1", "name": "SQL injection", "severity": "High", "description": "User input in SQL.",
         "location": {"file": "app.py", "start_line": 7, "end_line": 7},
         "identifiers": [{"type": "cwe", "name": "CWE-89", "value": "89"},
                         {"type": "gitlab_advanced_sast_id", "name": "python-sqli", "value": "python-sqli"}],
         "details": {"code_flows": {"type": "code_flows", "items": [[
             {"type": "code_flow_node", "node_type": "source",
              "file_location": {"type": "file_location", "file_name": "app.py", "line_start": 12, "line_end": 12}},
             {"type": "code_flow_node", "node_type": "sink",
              "file_location": {"type": "file_location", "file_name": "app.py", "line_start": 7, "line_end": 7}}]]}}},
        {"id": "rep-2", "name": "Hard-coded value in query", "severity": "Low", "description": "Constant.",
         "location": {"file": "app.py", "start_line": 17, "end_line": 17},
         "identifiers": [{"type": "cwe", "name": "CWE-89", "value": "89"}]},
    ],
}

gitlab = FastAPI()
calls = []


def _token(request: Request) -> str | None:
    bearer = request.headers.get("authorization", "")
    return bearer.removeprefix("Bearer ") if bearer.startswith("Bearer ") else request.headers.get("private-token")


@gitlab.middleware("http")
async def auth(request: Request, call_next):
    if request.url.path.startswith("/oauth/"):
        return await call_next(request)
    if _token(request) not in USERS:
        return JSONResponse({"message": "401 Unauthorized"}, status_code=401)
    calls.append((request.method, request.url.path))
    return await call_next(request)


@gitlab.get("/api/v4/user")
def user(request: Request): return USERS[_token(request)]


@gitlab.get("/api/v4/personal_access_tokens/self")
def scopes(): return {"scopes": ["api"]}


PROJECT = {"id": 1, "path_with_namespace": "grp/app", "name_with_namespace": "grp / app", "default_branch": "main",
           "web_url": "http://gl/grp/app", "http_url_to_repo": "http://gl/grp/app.git"}


@gitlab.get("/api/v4/projects")
def projects(): return [PROJECT]


@gitlab.get("/api/v4/projects/1")
def project(request: Request):
    level = ACCESS[_token(request)]
    return {**PROJECT, "permissions": {"project_access": {"access_level": level} if level else None, "group_access": None}}


@gitlab.get("/api/v4/projects/1/repository/branches")
def branches(): return [{"name": "feature/login", "default": False, "commit": {"id": SHA, "committed_date": "2026-10-20T10:00:00Z"}}]


@gitlab.get("/api/v4/projects/1/repository/commits")
def commits(): return [{"id": SHA, "short_id": SHA[:8], "title": "Add user lookup", "author_name": "Bob",
                        "committed_date": "2026-10-20T10:00:00Z"}]


@gitlab.get("/api/v4/projects/1/pipelines")
def pipelines(): return [{"id": 10, "iid": 5, "web_url": "http://gl/p/10"}]


@gitlab.get("/api/v4/projects/1/pipelines/10/jobs")
def jobs(): return [{"id": 100, "name": "gitlab-advanced-sast", "status": "success", "artifacts": [{"file_type": "sast"}]},
                    {"id": 101, "name": "unit-tests", "status": "success", "artifacts": []}]


@gitlab.get("/api/v4/projects/1/jobs/100/artifacts/gl-sast-report.json")
def report(): return REPORT


@gitlab.get("/api/v4/projects/1/repository/files/{path}/raw")
def raw(path: str):
    from fastapi.responses import PlainTextResponse
    from pathlib import Path
    return PlainTextResponse((Path(__file__).parent / "fixture_repo" / path).read_text())


@gitlab.get("/api/v4/projects/1/merge_requests")
def mrs(): return []


@gitlab.get("/api/v4/projects/1/issues")
def issues(search: str = ""):
    return [i for i in gitlab.state.setdefault("issues", []) if search in i["description"]]


# Group the security team is picked from. NO_ACCESS: members GitLab won't assign (no access to project 1).
GROUPS = [{"id": 50, "full_path": "sec/team", "full_name": "Security / Team"},
          {"id": 60, "full_path": "dev/apps", "full_name": "Dev / Apps"},  # where projects are requested
          {"id": 70, "full_path": "it/gitlab-admins", "full_name": "IT / GitLab admins"}]  # project admins
ADMIN_MEMBERS = [{"id": 1, "username": "alice", "name": "Alice Admin", "state": "active"},
                 {"id": 11, "username": "sam", "name": "Sam Lee", "state": "active"}]
PUBLIC_EMAILS = {1: "alice@corp.test"}  # sam has no public email
GROUP_MEMBERS = [{"id": 11, "username": "sam", "name": "Sam Lee", "state": "active"},
                 {"id": 12, "username": "tia", "name": "Tia Ng", "state": "active"},
                 {"id": 13, "username": "uma", "name": "Uma Roy", "state": "active"},
                 {"id": 14, "username": "vic", "name": "Vic Old", "state": "blocked"}]
NO_ACCESS: set[int] = set()


@gitlab.get("/api/v4/groups")
def groups(search: str = ""): return [g for g in GROUPS if search in g["full_path"]]


@gitlab.get("/api/v4/groups/50/members/all")
def group_members(page: int = 1): return GROUP_MEMBERS if page == 1 else []


@gitlab.get("/api/v4/groups/70/members/all")
def admin_members(page: int = 1): return ADMIN_MEMBERS if page == 1 else []


@gitlab.get("/api/v4/groups/{gid}")
def group(gid: int):
    found = next((g for g in GROUPS if g["id"] == gid), None)
    return found or JSONResponse({"message": "404 Group Not Found"}, status_code=404)


@gitlab.get("/api/v4/groups/{gid}/projects")
def group_projects(gid: int, search: str = ""):
    """Projects directly in a group: EXISTING_PATHS, created ones, and state["group_projects"] [{group_id, name, path}]."""
    group_path = next((g["full_path"] for g in GROUPS if g["id"] == gid), "")
    found = [{"name": p.rsplit("/", 1)[1].title(), "path": p.rsplit("/", 1)[1]}
             for p in EXISTING_PATHS if p.rsplit("/", 1)[0] == group_path]
    found += [{"name": p["name"], "path": p["path"]} for p in gitlab.state.get("created_projects", [])
              if p["namespace_id"] == gid]
    found += [p for p in gitlab.state.get("group_projects", []) if p["group_id"] == gid]
    s = search.lower()
    return [{"id": 800 + i, "name": p["name"], "path": p["path"], "path_with_namespace": f"{group_path}/{p['path']}"}
            for i, p in enumerate(found) if s in p["name"].lower() or s in p["path"].lower()]


@gitlab.get("/api/v4/groups/{gid}/subgroups")
def group_subgroups(gid: int, search: str = ""):
    return [{"id": 700 + i, "path": g["path"], "name": g["path"]}
            for i, g in enumerate(gitlab.state.get("subgroups", []))
            if g["group_id"] == gid and search.lower() in g["path"].lower()]


@gitlab.get("/api/v4/users/{uid}")
def other_user(uid: int):
    return {"id": uid, "username": f"u{uid}", "public_email": PUBLIC_EMAILS.get(uid, "")}


@gitlab.post("/api/v4/projects")
async def create_project(request: Request):
    """Records what the app asked for; with state["create_forbidden"] GitLab refuses, as for a Developer."""
    if gitlab.state.get("create_forbidden"):
        return JSONResponse({"message": "403 Forbidden"}, status_code=403)
    body = await request.json()
    gitlab.state.setdefault("created_projects", []).append(body)
    group_path = next(g["full_path"] for g in GROUPS if g["id"] == body["namespace_id"])
    full = f"{group_path}/{body['path']}"
    return {"id": 900 + len(gitlab.state["created_projects"]), "path_with_namespace": full, "default_branch": "main",
            "web_url": f"http://gl/{full}", "http_url_to_repo": f"http://gl/{full}.git",
            "ssh_url_to_repo": f"git@gl:{full}.git"}


def _assignees(ids: list[int]) -> list[dict]:
    people = {u["id"]: u for u in [*USERS.values(), *GROUP_MEMBERS]}
    return [{"id": i, "username": people.get(i, {}).get("username", f"u{i}")} for i in ids if i not in NO_ACCESS]


def _set_assignees(issue: dict, ids: list[int]):
    issue["assignees"] = _assignees(ids)
    issue["assignee_ids"] = [a["id"] for a in issue["assignees"]]


@gitlab.post("/api/v4/projects/1/issues")
async def new_issue(request: Request):
    body = await request.json()
    store = gitlab.state.setdefault("issues", [])
    iid = len(store) + 1
    issue = {"id": 1000 + iid, "iid": iid, "project_id": 1, "state": "opened", "notes": [],
             "web_url": f"http://gl/grp/app/-/issues/{iid}", **body}
    _set_assignees(issue, body.get("assignee_ids") or [])
    store.append(issue)
    return issue


@gitlab.get("/api/v4/projects/1/issues/{iid}")
def get_issue(iid: int): return next(i for i in gitlab.state["issues"] if i["iid"] == iid)


@gitlab.put("/api/v4/projects/1/issues/{iid}")
async def edit_issue(iid: int, request: Request):
    issue = next(i for i in gitlab.state["issues"] if i["iid"] == iid)
    body = await request.json()
    gitlab.state.setdefault("issue_edits", []).append((iid, body))
    issue.update({k: v for k, v in body.items() if k != "assignee_ids"})
    if "assignee_ids" in body:
        _set_assignees(issue, body["assignee_ids"])
    return issue


@gitlab.post("/api/v4/projects/1/issues/{iid}/notes")
async def issue_note(iid: int, request: Request):
    issue = next(i for i in gitlab.state["issues"] if i["iid"] == iid)
    issue["notes"].append((await request.json())["body"])
    return {"id": 500 + len(issue["notes"]), "body": issue["notes"][-1]}


@gitlab.post("/api/v4/projects/1/repository/branches")
async def new_branch(request: Request): return {"name": (await request.json())["branch"]}


@gitlab.post("/api/v4/projects/1/repository/commits")
async def new_commit(request: Request):
    body = await request.json()
    gitlab.state["last_commit"] = body
    return {"id": "f" * 40}


@gitlab.post("/api/v4/projects/1/merge_requests")
async def new_mr(request: Request): return {"iid": 7, "web_url": "http://gl/grp/app/-/merge_requests/7"}


@gitlab.post("/api/graphql")
async def graphql(request: Request):
    body = await request.json()
    q = body["query"]
    if "vulnerabilityDismiss" in q:
        gitlab.state.setdefault("dismissed", []).append(body["variables"])
        return {"data": {"vulnerabilityDismiss": {"vulnerability": {"id": body["variables"]["id"], "state": "DISMISSED"},
                                                  "errors": []}}}
    links = gitlab.state.setdefault("vuln_links", [])  # (vulnerability gid, issue iid, link type)
    if "vulnerabilitiesCreateIssue" in q:
        if gitlab.state.get("old_gitlab"):
            return {"errors": [{"message": "Field 'vulnerabilitiesCreateIssue' doesn't exist on type 'Mutation'"}]}
        store = gitlab.state.setdefault("issues", [])
        iid = len(store) + 1
        vuln = body["variables"]["vulns"][0]
        store.append({"id": 1000 + iid, "iid": iid, "project_id": 1, "state": "opened", "notes": [],
                      "web_url": f"http://gl/grp/app/-/issues/{iid}", "title": "Investigate vulnerability",
                      "description": "Generated by GitLab", "confidential": False, "assignee_ids": [],
                      "assignees": []})
        links.append((vuln, iid, "created"))
        return {"data": {"vulnerabilitiesCreateIssue": {"issue": {"id": f"gid://gitlab/Issue/{1000 + iid}",
                                                                  "iid": str(iid), "webUrl": store[-1]["web_url"]},
                                                        "errors": []}}}
    if "vulnerabilityIssueLinkCreate" in q:
        iid = int(body["variables"]["issue"].rsplit("/", 1)[-1]) - 1000
        links.extend((v, iid, "related") for v in body["variables"]["vulns"])
        return {"data": {"vulnerabilityIssueLinkCreate": {"errors": []}}}
    if "issueLinks" in q:
        issues = {i["iid"]: i for i in gitlab.state.get("issues", [])}
        return {"data": {"vulnerability": {"issueLinks": {"nodes": [
            {"issue": {"iid": str(iid), "webUrl": issues[iid]["web_url"], "state": issues[iid]["state"],
                       "projectId": 1}}
            for v, iid, _ in links if v == body["variables"]["id"] and iid in issues]}}}}
    if "securityReportSummary" in q:
        return {"data": {"project": {"pipeline": {"securityReportSummary": {"sast": {"vulnerabilitiesCount": 2}}}}}}
    if "securityReportFindings" in q:
        return {"data": {"project": {"pipeline": {"securityReportFindings": {
            "pageInfo": {"hasNextPage": False, "endCursor": None},
            "nodes": [{"uuid": "uuid-1", "title": "SQL injection", "severity": "HIGH", "state": "DETECTED",
                       "vulnerability": None, "location": {"file": "app.py", "startLine": 7, "endLine": 7},
                       "identifiers": [{"externalType": "cwe", "name": "CWE-89"}]}]}}}}}
    return {"errors": [{"message": "unexpected query"}]}


# ---- OAuth provider. authorize() stands in for the user signing in on GitLab's page and approving.
oauth = {"codes": {}, "refresh": {}, "expires_in": 7200, "token_calls": []}


def authorize(params: dict, account: str) -> str:
    assert params["client_id"] == OAUTH_APP["id"] and params["response_type"] == "code"
    assert params["scope"] == "api read_repository" and params["code_challenge_method"] == "S256"
    code = secrets.token_urlsafe(8)
    oauth["codes"][code] = (account, params["code_challenge"], params["redirect_uri"])
    return code


def _issue(account: str) -> dict:
    access, refresh = "gloat-" + secrets.token_urlsafe(8), "glort-" + secrets.token_urlsafe(8)
    USERS[access] = ACCOUNTS[account]
    ACCESS[access] = 30
    oauth["refresh"][refresh] = (account, access)
    return {"access_token": access, "refresh_token": refresh, "token_type": "Bearer",
            "expires_in": oauth["expires_in"], "created_at": 0}


def revoke(access: str):
    USERS.pop(access, None)


@gitlab.post("/oauth/token")
def token(grant_type: str = Form(...), client_id: str = Form(""), client_secret: str = Form(""), code: str = Form(""),
          code_verifier: str = Form(""), redirect_uri: str = Form(""), refresh_token: str = Form("")):
    oauth["token_calls"].append(grant_type)
    if (client_id, client_secret) != (OAUTH_APP["id"], OAUTH_APP["secret"]):
        return JSONResponse({"error": "invalid_client"}, status_code=401)
    if grant_type == "authorization_code":
        account, challenge, redirect = oauth["codes"].pop(code, (None, None, None))
        expected = base64.urlsafe_b64encode(hashlib.sha256(code_verifier.encode()).digest()).rstrip(b"=").decode()
        if account is None or expected != challenge or redirect != redirect_uri:
            return JSONResponse({"error": "invalid_grant"}, status_code=400)
        return _issue(account)
    if grant_type == "refresh_token" and refresh_token in oauth["refresh"]:
        account, old_access = oauth["refresh"].pop(refresh_token)  # GitLab rotates both tokens
        revoke(old_access)
        return _issue(account)
    return JSONResponse({"error": "invalid_grant"}, status_code=400)


EXISTING_PATHS = {"dev/apps/existing"}


@gitlab.get("/api/v4/projects/{full:path}")  # last: GET /projects/<url-encoded group/name>, after every /projects/1/... route
def project_by_path(full: str):
    created = {f"dev/apps/{p['path']}" for p in gitlab.state.get("created_projects", [])}
    if full in EXISTING_PATHS | created:
        return {"id": 999, "path_with_namespace": full}
    return JSONResponse({"message": "404 Project Not Found"}, status_code=404)


gitlab.state = {}

vllm = FastAPI()
vllm.state.load = {"now": 0, "peak": 0, "delay": 0.0}  # requests in flight, for the parallel-request tests
vllm.state.thinking = []  # chat_template_kwargs.enable_thinking of each request
vllm.state.cut = {"left": 0, "seen": []}  # replies to cut off at the token limit, and each request's (max_tokens, user)
# Streamed replies: seconds between content pieces, requests that hang after the first chunk, and answering plain
# JSON (a server that ignores "stream").
vllm.state.stream = {"gap": 0.0, "stall": 0, "plain": False, "requests": 0}
# The model's context: limit (0: none) and whether /v1/models reports it; prompts count one token per `chars`
# characters. too_long refuses the next n requests as too long anyway, reporting prompt_tokens.
vllm.state.context = {"limit": 0, "advertise": False, "chars": 3.2, "too_long": 0, "prompt_tokens": 0}


@vllm.get("/v1/models")
def models():
    ctx = vllm.state.context
    model = {"id": "test-model"}
    if ctx["advertise"] and ctx["limit"]:
        model["max_model_len"] = ctx["limit"]
    return {"data": [model]}


def _too_long(body: dict):
    """vLLM's answer to a prompt that, with the reply, doesn't fit in the model's context."""
    ctx = vllm.state.context
    prompt = int(sum(len(m["content"]) for m in body["messages"]) / ctx["chars"])
    if ctx["too_long"] > 0:
        ctx["too_long"] -= 1
        prompt = ctx["prompt_tokens"]
    elif not ctx["limit"] or prompt + body["max_tokens"] <= ctx["limit"]:
        return None
    limit = ctx["limit"] or prompt
    return JSONResponse({"object": "error", "type": "BadRequestError", "code": 400, "message": (
        f"This model's maximum context length is {limit} tokens. However, you requested {body['max_tokens']} output "
        f"tokens and your prompt contains at least {prompt + 1} tokens, for a total of at least "
        f"{prompt + 1 + body['max_tokens']} tokens. Please reduce the length of the input prompt or the number of "
        "requested output tokens.")}, status_code=400)


@vllm.post("/v1/chat/completions")
async def chat(request: Request):
    load = vllm.state.load
    load["now"] += 1
    load["peak"] = max(load["peak"], load["now"])
    try:
        await asyncio.sleep(load["delay"])
        body = await request.json()
        refused = _too_long(body)
        if refused is not None:
            return refused
        reply = await _chat(body)
    finally:
        load["now"] -= 1
    st = vllm.state.stream
    st["requests"] += 1
    if not body.get("stream") or st["plain"]:
        return reply
    stall = st["stall"] > 0
    st["stall"] -= stall
    return StreamingResponse(_sse(reply, st["gap"], stall), media_type="text/event-stream")


async def _sse(reply: dict, gap: float, stall: bool):
    """The reply as vLLM streams it: a role chunk, the content in pieces, the finish reason, the usage, [DONE]."""
    def data(obj):
        return f"data: {json.dumps(obj)}\n\n"
    yield data({"choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}}]})
    if stall:
        await asyncio.sleep(10)  # longer than the tests' timeout; the client gives up first
        return
    content = reply["choices"][0]["message"]["content"]
    size = max(1, -(-len(content) // 5))
    for i in range(0, len(content), size):
        if gap:
            await asyncio.sleep(gap)
        yield data({"choices": [{"index": 0, "delta": {"content": content[i:i + size]}}]})
    yield data({"choices": [{"index": 0, "delta": {}, "finish_reason": reply["choices"][0]["finish_reason"]}]})
    yield data({"choices": [], "usage": reply["usage"]})
    yield "data: [DONE]\n\n"


async def _chat(body: dict):
    system, user = body["messages"][0]["content"], body["messages"][1]["content"]
    cut = vllm.state.cut
    cut["seen"].append((body["max_tokens"], user))
    vllm.state.thinking.append((body.get("chat_template_kwargs") or {}).get("enable_thinking"))
    assert body["response_format"]["type"] == "json_schema"
    if "triaging" in system:
        if "Location: app.py:7-7" in user:
            out = {"verdict": "true_positive", "confidence": 0.9, "source": "request.args name (app.py:12)",
                   "sink": "cur.execute (app.py:7)", "mitigations": "none",
                   "reasoning": "The name parameter is formatted into SQL.", "evidence": ["app.py:7 - string formatting into SQL"]}
        else:
            out = {"verdict": "false_positive", "confidence": 0.8, "source": "constant", "sink": "cur.execute",
                   "mitigations": "constant query", "reasoning": "The query is a constant.", "evidence": ["app.py:17"]}
    else:
        out = {"edits": [{"file": "app.py",
                          "original": "    cur.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)",
                          "replacement": "    cur.execute(\"SELECT * FROM users WHERE name = ?\", (name,))"}],
               "explanation": "Use a parameterized query.", "suggested_test": "def test_quote(): get_user(\"x'\")"}
    if cut["left"] > 0:
        cut["left"] -= 1
        return {"choices": [{"message": {"content": json.dumps(out)[:40]}, "finish_reason": "length"}],
                "usage": {"completion_tokens": body["max_tokens"]}}
    content = json.dumps(out)
    if (body.get("chat_template_kwargs") or {}).get("enable_thinking"):  # as Qwen3 without a reasoning parser
        content = "<think>Let me trace the input from source to sink {first}.</think>\n\n" + content
    return {"choices": [{"message": {"content": content}, "finish_reason": "stop"}],
            "usage": {"completion_tokens": 400 if "<think>" in content else 120}}
