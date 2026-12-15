"""GitLab REST + GraphQL client. Every call uses the signed-in user's own token, so GitLab
enforces that user's permissions for reads and write-backs."""
import base64
import io
import json
import logging
import os
import subprocess
import zipfile
from collections.abc import Callable
from pathlib import Path
from urllib.parse import quote

import httpx

from .config import settings

log = logging.getLogger(__name__)

GROUPS_PER_PAGE = 100  # the Request a project list; more are found by typing
SAST_JOB_HINTS = ("sast",)  # job names like gitlab-advanced-sast, semgrep-sast


class GitLabError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class GitLabClient:
    def __init__(self, token: str, token_type: str = "access_token", base_url: str | None = None,
                 refresh: Callable[[], str] | None = None):
        """refresh: for GitLab sign-in tokens, returns a renewed token when GitLab rejects the current one."""
        self.base_url = (base_url or settings.gitlab_url).rstrip("/")
        self.token = token
        self.token_type = token_type
        self.refresh = refresh if token_type == "oauth" else None
        self.http = httpx.Client(base_url=f"{self.base_url}/api/v4", verify=settings.tls_verify, timeout=60)
        self.gql_http = httpx.Client(verify=settings.tls_verify, timeout=60)
        self._use(token)

    def _use(self, token: str):
        self.token = token
        headers = {"Authorization": f"Bearer {token}"} if self.token_type == "oauth" else {"PRIVATE-TOKEN": token}
        for client in (self.http, self.gql_http):
            client.headers.pop("Authorization", None)
            client.headers.pop("PRIVATE-TOKEN", None)
            client.headers.update(headers)

    def _send(self, client: httpx.Client, method: str, url: str, **kw) -> httpx.Response:
        """One request; a rejected GitLab sign-in token is renewed once and the request repeated."""
        r = client.request(method, url, **kw)
        if r.status_code == 401 and self.refresh:
            try:
                self._use(self.refresh())
            except Exception as exc:  # noqa: BLE001 - OAuthError carries the message for the user
                raise GitLabError(str(exc), 401) from exc
            r = client.request(method, url, **kw)
        return r

    def close(self):
        self.http.close()
        self.gql_http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # ---------- low level ----------
    def _req(self, method: str, path: str, **kw) -> httpx.Response:
        try:
            r = self._send(self.http, method, path, **kw)
        except httpx.HTTPError as exc:
            raise GitLabError(f"Can't reach GitLab at {self.base_url}: {exc}") from exc
        if r.status_code == 401:
            raise GitLabError("GitLab rejected the token. Check it in Settings.", 401)
        if r.status_code == 403:
            raise GitLabError("Your GitLab token doesn't have permission for this action.", 403)
        if r.status_code >= 400:
            raise GitLabError(f"GitLab returned {r.status_code} for {path}: {r.text[:300]}", r.status_code)
        return r

    def get(self, path, **params):
        return self._req("GET", path, params=params).json()

    def post(self, path, payload):
        return self._req("POST", path, json=payload).json()

    def put(self, path, payload):
        return self._req("PUT", path, json=payload).json()

    def graphql(self, query: str, variables: dict | None = None) -> dict:
        try:
            r = self._send(self.gql_http, "POST", f"{self.base_url}/api/graphql",
                           json={"query": query, "variables": variables or {}})
        except httpx.HTTPError as exc:
            raise GitLabError(f"Can't reach GitLab GraphQL: {exc}") from exc
        if r.status_code == 401:
            raise GitLabError("GitLab rejected the token. Check it in Settings.", 401)
        body = r.json()
        if body.get("errors"):
            raise GitLabError("GraphQL: " + "; ".join(e.get("message", "") for e in body["errors"]))
        return body.get("data") or {}

    # ---------- identity ----------
    def current_user(self) -> dict:
        return self.get("/user")

    def token_scopes(self) -> list[str]:
        """Scopes of a personal/project/group access token (not available for OAuth tokens)."""
        if self.token_type == "oauth":
            return []
        try:
            return self.get("/personal_access_tokens/self").get("scopes", [])
        except GitLabError:
            return []

    # ---------- groups (the Admin › Security team page) ----------
    def groups(self, search: str = "") -> list[dict]:
        return self.get("/groups", search=search, order_by="name", per_page=20)

    def group_members(self, group_id: int) -> list[dict]:
        """Active members of a group, including those inherited from parent groups."""
        out, page = [], 1
        while True:
            batch = self.get(f"/groups/{group_id}/members/all", per_page=100, page=page)
            out.extend(m for m in batch if m.get("state", "active") == "active")
            if len(batch) < 100:
                return out
            page += 1

    def user(self, user_id: int) -> dict:
        return self.get(f"/users/{user_id}")

    # ---------- project requests ----------
    def groups_for_projects(self, search: str = "") -> list[dict]:
        """Groups and sub-groups where the token's user is at least Developer: where they can ask for a project."""
        return self.get("/groups", search=search, min_access_level=30, order_by="name", per_page=GROUPS_PER_PAGE,
                        all_available="false")

    def group(self, group_id: int) -> dict:
        return self.get(f"/groups/{group_id}", with_projects="false")

    def project_by_path(self, full_path: str) -> dict | None:
        """The project at `group/sub-group/name`, or None if there is none (or the token can't see it)."""
        try:
            return self.get(f"/projects/{quote(full_path, safe='')}")
        except GitLabError as exc:
            if exc.status == 404:
                return None
            raise

    def path_taken(self, group_id: int, group_path: str, name: str, path: str) -> str | None:
        """Why a project `name` at `group_path/path` can't be created, or None. GitLab needs both the name and the
        path to be unique in the group (ignoring case), and projects and sub-groups share one set of paths."""
        full = f"{group_path}/{path}"
        if self.project_by_path(full):  # also finds a project renamed away from this path (GitLab redirects it)
            return f"A project already exists at {full}."
        for term in dict.fromkeys([path, name]):
            for p in self.get(f"/groups/{group_id}/projects", search=term, include_subgroups="false", simple="true",
                              per_page=100):
                if (p.get("path") or "").lower() == path.lower():
                    return f"A project already exists at {full}."
                if (p.get("name") or "").lower() == name.lower():
                    return (f"A project named \"{p['name']}\" already exists in {group_path} "
                            f"(at {p.get('path_with_namespace') or group_path + '/' + str(p.get('path'))}).")
        for g in self.get(f"/groups/{group_id}/subgroups", search=path, per_page=100):
            if (g.get("path") or "").lower() == path.lower():
                return f"A sub-group already uses the address {full}."
        return None

    def create_project(self, namespace_id: int, name: str, path: str, description: str = "") -> dict:
        """A private project whose repository starts with a README on `main`, so the default branch exists (and
        GitLab's default branch protection applies to it) before anyone pushes."""
        return self.post("/projects", {"namespace_id": namespace_id, "name": name, "path": path,
                                       "description": description, "visibility": "private",
                                       "initialize_with_readme": True, "default_branch": "main"})

    # ---------- picker ----------
    def projects(self, search: str = "", page: int = 1) -> list[dict]:
        return self.get("/projects", membership="true", simple="true", search=search, order_by="last_activity_at",
                        per_page=30, page=page)

    def project(self, project_id: int) -> dict:
        return self.get(f"/projects/{project_id}")

    @staticmethod
    def access_level(project: dict) -> int:
        """The user's role on a project from GET /projects/:id (30 = Developer); direct or through its group."""
        perms = project.get("permissions") or {}
        return max((perms.get(k) or {}).get("access_level") or 0 for k in ("project_access", "group_access"))

    def branches(self, project_id: int, search: str = "") -> list[dict]:
        return self.get(f"/projects/{project_id}/repository/branches", search=search, per_page=50)

    def commits(self, project_id: int, ref: str, page: int = 1) -> list[dict]:
        return self.get(f"/projects/{project_id}/repository/commits", ref_name=ref, per_page=20, page=page)

    def pipelines_for_sha(self, project_id: int, sha: str) -> list[dict]:
        return self.get(f"/projects/{project_id}/pipelines", sha=sha, order_by="id", sort="desc", per_page=10)

    def pipeline_jobs(self, project_id: int, pipeline_id: int) -> list[dict]:
        return self.get(f"/projects/{project_id}/pipelines/{pipeline_id}/jobs", per_page=100, include_retried="false")

    @staticmethod
    def is_sast_job(job: dict) -> bool:
        if any(a.get("file_type") == "sast" for a in job.get("artifacts") or []):
            return True
        return any(h in (job.get("name") or "").lower() for h in SAST_JOB_HINTS)

    def scan_status(self, project_id: int, sha: str) -> dict:
        """State of the SAST scan for a commit: none | running | failed | finished."""
        pipelines = self.pipelines_for_sha(project_id, sha)
        if not pipelines:
            return {"state": "none", "label": "No pipeline"}
        for p in pipelines:  # newest first
            sast = [j for j in self.pipeline_jobs(project_id, p["id"]) if self.is_sast_job(j)]
            if not sast:
                continue
            states = {j["status"] for j in sast}
            info = {"pipeline_id": p["id"], "pipeline_iid": p.get("iid"), "pipeline_url": p.get("web_url"),
                    "jobs": [{"id": j["id"], "name": j["name"], "status": j["status"]} for j in sast]}
            if states & {"created", "pending", "running", "waiting_for_resource", "preparing", "scheduled"}:
                return {**info, "state": "running", "label": "Scan running"}
            if "success" in states:
                return {**info, "state": "finished", "label": "Scanned"}
            return {**info, "state": "failed", "label": "Scan failed"}
        return {"state": "none", "label": "No SAST job"}

    def sast_finding_count(self, project_path: str, pipeline_iid: int) -> int | None:
        q = """query($p: ID!, $iid: ID!) { project(fullPath: $p) { pipeline(iid: $iid) {
                 securityReportSummary { sast { vulnerabilitiesCount } } } } }"""
        try:
            d = self.graphql(q, {"p": project_path, "iid": str(pipeline_iid)})
            return d["project"]["pipeline"]["securityReportSummary"]["sast"]["vulnerabilitiesCount"]
        except (GitLabError, KeyError, TypeError):
            return None

    # ---------- findings ----------
    def sast_report(self, project_id: int, job_id: int) -> dict:
        """gl-sast-report.json from a job's artifacts (raw path first, then the archive)."""
        try:
            r = self._req("GET", f"/projects/{project_id}/jobs/{job_id}/artifacts/gl-sast-report.json")
            return r.json()
        except GitLabError as exc:
            if exc.status not in (404, None):
                raise
        r = self._req("GET", f"/projects/{project_id}/jobs/{job_id}/artifacts")
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            for name in zf.namelist():
                if name.endswith("gl-sast-report.json") or name.endswith("sast-report.json"):
                    return json.loads(zf.read(name))
        raise GitLabError(f"Job {job_id} has no SAST report artifact.")

    def sast_severity_counts(self, project_path: str, pipeline_iid: int) -> dict[str, int] | None:
        """Findings per severity for the commit picker (first 1000 findings; None if GitLab can't say)."""
        try:
            findings = self.pipeline_security_findings(project_path, pipeline_iid, max_pages=10)
        except GitLabError:
            return None
        counts: dict[str, int] = {}
        for f in findings:
            sev = (f.get("severity") or "unknown").lower()
            counts[sev] = counts.get(sev, 0) + 1
        return counts

    def pipeline_security_findings(self, project_path: str, pipeline_iid: int, max_pages: int = 1000) -> list[dict]:
        """Findings as GitLab tracks them for this pipeline: UUID, state, linked vulnerability ID."""
        q = """query($p: ID!, $iid: ID!, $after: String) { project(fullPath: $p) { pipeline(iid: $iid) {
          securityReportFindings(reportType: ["sast"], first: 100, after: $after) {
            pageInfo { hasNextPage endCursor }
            nodes { uuid title severity state
              vulnerability { id state }
              location { ... on VulnerabilityLocationSast { file startLine endLine } }
              identifiers { externalType name } } } } } }"""
        out, after = [], None
        for _ in range(max_pages):
            d = self.graphql(q, {"p": project_path, "iid": str(pipeline_iid), "after": after})
            conn = ((d.get("project") or {}).get("pipeline") or {}).get("securityReportFindings") or {}
            out.extend(conn.get("nodes") or [])
            if not (conn.get("pageInfo") or {}).get("hasNextPage"):
                return out
            after = conn["pageInfo"]["endCursor"]
        return out

    def file_raw(self, project_id: int, path: str, ref: str) -> str:
        r = self._req("GET", f"/projects/{project_id}/repository/files/{quote(path, safe='')}/raw", params={"ref": ref})
        return r.text

    # ---------- checkout ----------
    def checkout(self, http_url_to_repo: str, sha: str, branch: str, dest: Path) -> None:
        """Shallow fetch of exactly `sha`. The token is passed per command, never written to .git/config."""
        user = "oauth2"
        basic = base64.b64encode(f"{user}:{self.token}".encode()).decode()
        cfg = ["-c", f"http.extraHeader=Authorization: Basic {basic}"]
        if settings.tls_verify is False:
            cfg += ["-c", "http.sslVerify=false"]
        elif isinstance(settings.tls_verify, str):
            cfg += ["-c", f"http.sslCAInfo={settings.tls_verify}"]

        def git(*args, check=True):
            res = subprocess.run(["git", *cfg, *args], cwd=dest, capture_output=True, text=True, timeout=1800,
                                 env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
            if check and res.returncode != 0:
                raise GitLabError(f"git {args[0]} failed: {res.stderr.strip()[-500:]}")
            return res

        dest.mkdir(parents=True, exist_ok=True)
        git("init", "-q")
        git("remote", "add", "origin", http_url_to_repo)
        if git("fetch", "-q", "--depth", "1", "origin", sha, check=False).returncode != 0:
            # Server doesn't allow fetching by SHA: fetch the branch history instead.
            if git("fetch", "-q", "--depth", "200", "origin", branch, check=False).returncode != 0:
                git("fetch", "-q", "origin", branch)
        git("-c", "advice.detachedHead=false", "checkout", "-q", sha)

    # ---------- write-back ----------
    # ---------- issues for a finding ----------
    @staticmethod
    def issue_marker(finding_uuid: str) -> str:
        """Hidden line in the issues this app creates, so a finding's issue is found again without a vulnerability record."""
        return f"<!-- vulntriage-finding: {finding_uuid} -->"

    def _vulnerability_issues(self, vulnerability_gid: str) -> list[dict]:
        q = """query($id: VulnerabilityID!) { vulnerability(id: $id) { issueLinks { nodes {
                 issue { iid webUrl state projectId } } } } }"""
        d = self.graphql(q, {"id": vulnerability_gid})
        nodes = (((d.get("vulnerability") or {}).get("issueLinks") or {}).get("nodes")) or []
        return [{"project_id": n["issue"].get("projectId"), "iid": int(n["issue"]["iid"]),
                 "web_url": n["issue"]["webUrl"], "state": n["issue"].get("state")} for n in nodes if n.get("issue")]

    def find_finding_issue(self, project_id: int, finding_uuid: str, vulnerability_gid: str | None) -> dict | None:
        """An existing issue for the finding: one linked to its vulnerability, else one this app created for it.
        Open issues win over closed ones."""
        found = []
        if vulnerability_gid:
            try:
                found = self._vulnerability_issues(vulnerability_gid)
            except GitLabError as exc:
                log.warning("Couldn't read issue links of %s: %s", vulnerability_gid, exc)
        if not found:
            marker = self.issue_marker(finding_uuid)
            for i in self.get(f"/projects/{project_id}/issues", search=finding_uuid, **{"in": "description"},
                              per_page=20, order_by="created_at", sort="desc"):
                if marker in (i.get("description") or ""):
                    found.append({"project_id": i.get("project_id"), "iid": i["iid"], "web_url": i["web_url"],
                                  "state": i.get("state")})
        if not found:
            return None
        found.sort(key=lambda i: i.get("state") != "opened")
        issue = found[0]
        issue["project_id"] = issue.get("project_id") or project_id
        return issue

    def _create_issue_from_vulnerability(self, project_id: int, vulnerability_gid: str) -> dict:
        """An issue GitLab creates from the vulnerability, as its "Create issue" button does: the link has type
        `created`, so the issue shows "Created from vulnerability". Raises GitLabError when GitLab can't
        (older GitLab without the mutation, or no permission)."""
        q = """mutation($p: ProjectID!, $vulns: [VulnerabilityID!]!) {
                 vulnerabilitiesCreateIssue(input: {project: $p, vulnerabilityIds: $vulns}) {
                   issue { id iid webUrl } errors } }"""
        d = self.graphql(q, {"p": f"gid://gitlab/Project/{project_id}", "vulns": [vulnerability_gid]})
        res = d.get("vulnerabilitiesCreateIssue") or {}
        if res.get("errors"):
            raise GitLabError("; ".join(res["errors"]))
        if not res.get("issue"):
            raise GitLabError("GitLab didn't return the new issue.")
        return res["issue"]

    def _link_issue_to_vulnerability(self, issue_id: int, vulnerability_gid: str) -> str | None:
        """Links an existing issue to the vulnerability as `related`; returns why it failed, or None."""
        q = """mutation($issue: IssueID!, $vulns: [VulnerabilityID!]!) {
                 vulnerabilityIssueLinkCreate(input: {issueId: $issue, vulnerabilityIds: $vulns}) { errors } }"""
        try:
            d = self.graphql(q, {"issue": f"gid://gitlab/Issue/{issue_id}", "vulns": [vulnerability_gid]})
        except GitLabError as exc:
            return str(exc)
        errors = (d.get("vulnerabilityIssueLinkCreate") or {}).get("errors")
        return "; ".join(errors) if errors else None

    def create_finding_issue(self, project_id: int, title: str, description: str,
                             vulnerability_gid: str | None, assignee_ids: list[int] | None = None) -> dict:
        """Confidential issue assigned to `assignee_ids` (default: the token's owner). With a vulnerability, GitLab
        creates it from the vulnerability (link `created`); an older GitLab gets a plain issue linked as `related`.
        `assignees` in the result are those GitLab kept (it drops users who can't be assigned). `link` is
        "created", "related" or None, with `link_error` saying why when there is no link."""
        if assignee_ids is None:
            assignee_ids = [self.current_user()["id"]]
        fields = {"title": title[:255], "description": description, "assignee_ids": assignee_ids,
                  "confidential": True}
        link, link_error = None, None
        if not vulnerability_gid:
            link_error = "GitLab has no vulnerability record for this finding (only default-branch pipelines get one)"
        else:
            try:
                created = self._create_issue_from_vulnerability(project_id, vulnerability_gid)
            except GitLabError as exc:
                log.warning("Couldn't create an issue from %s, creating a plain one: %s", vulnerability_gid, exc)
            else:  # our title, analysis and marker replace the text GitLab generated
                issue = self.put(f"/projects/{project_id}/issues/{created['iid']}", fields)
                link = "created"
        if link is None:
            issue = self.post(f"/projects/{project_id}/issues", fields)
            if vulnerability_gid:
                link_error = self._link_issue_to_vulnerability(issue["id"], vulnerability_gid)
                if link_error:  # the issue is still found again through its marker
                    log.warning("Issue %s not linked to %s: %s", issue["iid"], vulnerability_gid, link_error)
                else:
                    link = "related"
        return {"project_id": project_id, "iid": int(issue["iid"]), "web_url": issue["web_url"], "state": "opened",
                "assignees": issue.get("assignees") or [], "link": link, "link_error": link_error}

    def add_issue_assignees(self, project_id: int, issue_iid: int, user_ids: list[int]) -> list[dict]:
        """Adds users to an issue's assignees, keeping the current ones; returns the assignees GitLab now has."""
        issue = self.get(f"/projects/{project_id}/issues/{issue_iid}")
        current = [a["id"] for a in issue.get("assignees") or []]
        wanted = current + [i for i in user_ids if i not in current]
        if wanted == current:
            return issue.get("assignees") or []
        return self.put(f"/projects/{project_id}/issues/{issue_iid}", {"assignee_ids": wanted}).get("assignees") or []

    def issue_note(self, project_id: int, issue_iid: int, body: str) -> dict:
        return self.post(f"/projects/{project_id}/issues/{issue_iid}/notes", {"body": body})

    def dismiss_vulnerability(self, vulnerability_gid: str, comment: str) -> dict:
        q = """mutation($id: VulnerabilityID!, $c: String) { vulnerabilityDismiss(input: {id: $id, comment: $c,
                 dismissalReason: FALSE_POSITIVE}) { vulnerability { id state } errors } }"""
        d = self.graphql(q, {"id": vulnerability_gid, "c": comment})["vulnerabilityDismiss"]
        if d.get("errors"):
            raise GitLabError("; ".join(d["errors"]))
        return d["vulnerability"] or {}

    def create_fix_mr(self, project_id: int, base_sha: str, target_branch: str, new_branch: str,
                      files: dict[str, str], title: str, description: str) -> dict:
        self.post(f"/projects/{project_id}/repository/branches", {"branch": new_branch, "ref": base_sha})
        self.post(f"/projects/{project_id}/repository/commits", {
            "branch": new_branch, "commit_message": title,
            "actions": [{"action": "update", "file_path": p, "content": c} for p, c in files.items()]})
        return self.post(f"/projects/{project_id}/merge_requests", {
            "source_branch": new_branch, "target_branch": target_branch, "title": title,
            "description": description, "remove_source_branch": True})
