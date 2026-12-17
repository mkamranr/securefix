# Configuration

All settings live in `.env` next to `docker-compose.yml`; see [`deploy/.env.example`](../deploy/.env.example) for
the full list. Some model settings can also be changed by administrators on the **Admin** page.

## Environment variables

| Variable | Purpose |
| --- | --- |
| `VT_GITLAB_URL` | Base URL of the self-hosted GitLab |
| `VT_GITLAB_OAUTH_ID`, `VT_GITLAB_OAUTH_SECRET` | Optional defaults for [GitLab sign-in](#gitlab-sign-in); usually set under **Administration › GitLab sign-in** instead |
| `VT_PUBLIC_URL` | The app's address as users open it, e.g. `https://securefix.internal`. Only needed when the callback URL shown under **Administration › GitLab sign-in** is wrong |
| `VT_LLM_BASE_URL`, `VT_LLM_MODEL` | vLLM endpoint and served model name. These and the other `VT_LLM_*` values are defaults (see [Model settings](#model-settings-admin-page)) |
| `VT_LLM_API_KEY` | API key for vLLM, if it requires one |
| `VT_LLM_STRUCTURED_OUTPUT` | `true` to request `response_format: json_schema` from vLLM |
| `VT_SECRET_KEY` | Master secret for sessions and token encryption. Never change it after first use |
| `POSTGRES_PASSWORD` | Password of the bundled Postgres |
| `VT_CONTEXT_TOKEN_BUDGET` | Tokens of code per finding (default 100000; the model's window is larger, but precision drops on very long prompts). Administrators can change it under **Administration › Local model** as *Code per finding*. Without `VT_TOKENIZER_PATH` the code is counted with an estimate the model may exceed by up to 1.5 times, so the app sends less code when the code (counted that way), about 6000 tokens of prompt and the reply wouldn't fit vLLM's `--max-model-len`; if vLLM still refuses a prompt as too long, it is sent once more with less code |
| `VT_TRIAGE_VOTES` | Independent triage runs per finding (default 3) |
| `VT_LLM_MAX_TOKENS` | Longest triage reply in tokens (default 4096, 1024 to 32768). A reply cut off at this limit is retried once with twice as many. The prompt plus the reply must fit the model's context length |
| `VT_LLM_THINKING` | Default for new analyses: `true` lets a reasoning model (Qwen3) think before it answers, `false` answers directly (default `true`). Users choose per analysis; it is sent to vLLM as `chat_template_kwargs.enable_thinking`. Thinking uses part of `VT_LLM_MAX_TOKENS` |
| `VT_LLM_PARALLEL` | Model requests one analysis sends at the same time (default 4, 1 to 32). Total load on vLLM is this × `VT_WORKER_THREADS` × worker containers; lower it if vLLM logs preemptions or requests stall |
| `VT_LLM_TIMEOUT_S` | Longest time vLLM may send nothing while answering (default 900 seconds, 10 to 3600): waiting in its queue, or stalled. Replies are streamed, so a long reply that keeps arriving is never cut off by it. A stalled request is retried once, then the finding fails with *vLLM sent nothing for N s* |
| `VT_WORKER_THREADS` | Analysis jobs each worker container runs in parallel (default 2) |
| `VT_CA_BUNDLE_IN_CONTAINER` | CA bundle path inside the containers (default `/certs/ca.pem`, mounted from `certs/ca.pem`) |
| `VT_TOKENIZER_PATH` | Tokenizer directory for exact token counts (image built with `INSTALL_TOKENIZER=1`; mount the files). With it, more of the model's context can be used for code |
| `VT_CWE_XML` | MITRE CWE catalogue added to prompts, e.g. `/opt/rules/cwec_v4.15.xml` (optional) |
| `HTTP_PORT` | Host port the app is published on over plain HTTP (default 8080) |
| `VT_COOKIE_SECURE` | `false` for plain HTTP; `true` behind the HTTPS proxy |
| `COMPOSE_PROFILES=https`, `HTTPS_PORT` | Turn on the nginx HTTPS proxy and choose its host port (also set `VT_TRUSTED_PROXIES=*`) |

## Model settings (Administration › Local model)

Administrators can override the vLLM URL, model, API key, timeout, *Parallel requests*, *Max tokens per reply*,
*Code per finding* (4,000 to 1,000,000 tokens), *Thinking* (the default for new analyses) and structured output
under **Administration › Local model (LLM)**. The overrides are stored in the database and apply to new analyses without a
restart. **Reset to the values in .env** undoes them.

*Code per finding* is the most code the model sees for one finding. The code, prompts and reply (including the
model's thinking) must fit vLLM's `--max-model-len`. For example, with a 128K window, keep it at about 100,000 when
*Max tokens per reply* is 16,384. Each analysis records the budget it used, shown in its header, in History and in
the Excel report.

## GitLab sign-in

With GitLab sign-in, users sign in with their GitLab account (which can itself be their AD account), and the app
gets their GitLab token from the sign-in. Nobody creates or pastes a token. Windows and local sign-in keep working
alongside it.

1. In GitLab, as an administrator, open **Admin › Applications › New application**.
2. Name it *SecureFix*. Set the **Redirect URI** to the callback URL shown under **Administration › GitLab sign-in** in this
   app, e.g. `https://securefix.internal/login/gitlab/callback`.
3. Tick **Trusted** (users aren't asked to approve the app) and **Confidential**, and the scopes `api` and
   `read_repository`.
4. Save, then enter the **Application ID** and **Secret** under **Administration › GitLab sign-in**, tick
   **Allow GitLab sign-in** and save. The login page now shows **Sign in with GitLab**.

How accounts are matched:

- The first GitLab sign-in creates a profile with the GitLab username. It is a normal user; administrators set roles
  under **Administration › Users**.
- If a **Windows** profile with the same username exists, it is reused, so the person keeps their analyses and role.
- A **local** account with the same username is never linked, because that would let a GitLab account take it
  over. Rename or delete the local account first.
- Blocked GitLab accounts can't sign in.

GitLab's OAuth tokens expire after two hours. The app renews them automatically with the refresh token, including
during long analyses. If the token was revoked in GitLab, the user is asked to sign in with GitLab again.

If the redirect URI shown under **Administration › GitLab sign-in** isn't the address users open (for example behind a proxy that doesn't
pass the original host), set **App address** there or `VT_PUBLIC_URL`.

## GitLab tokens

Users who sign in with GitLab don't need one. While GitLab sign-in is on, the token form is hidden on **Settings**
and people connect by signing in with GitLab. While it is off, everyone saves their own token on **Settings**.

- `read_api` + `read_repository`: analyze commits.
- `api`: also create and comment on issues, open fix merge requests and dismiss findings.

A user needs at least the Developer role on a project to see its vulnerabilities. Creating an issue needs at least
the Reporter role, and linking it to a vulnerability needs Developer.

## Security team

Under **Administration › Security team**, an administrator picks the people that posted analyses can be assigned to:
search for a GitLab group (e.g. your security group), then tick the members who triage. Not every member of the group
has to be on the team. The groups and members are read with the administrator's own GitLab token, so save one on
**Settings** (or sign in with GitLab) first. Saving with no one ticked clears the team.

When a team is set, the job page offers **Assign to me** or **Assign to security team** when posting. With the team,
every member becomes an assignee of the finding's issue and gets a GitLab To-Do. Several assignees per issue need
GitLab Premium or Ultimate. People also need access to the project to be assigned; GitLab leaves out anyone without it,
and the person posting is told who was left out.

## Project admins

Developers can't create a usable project themselves: GitLab protects `main`, so a project a Developer creates never
gets a `main` branch. Instead they request one under **Projects › Request a project**, and a *project admin* approves
it.

Under **Administration › Project admins**, an administrator picks these people from a GitLab group, the same way as the
security team. When a request is made, every project admin is emailed the details (who asked, with their email; the
group; the project name and address; the description), with **Approve** and **Reject** buttons. *Reply-To* is the
requester, so a reply goes to them. The buttons open the request in SecureFix with the decision ready to confirm; a link
alone never decides, because mail security scanners open every link in an email. Someone who isn't signed in is sent
to sign in and then back to the request. Only project admins can approve or reject; being an app administrator isn't
enough. The app recognizes a project admin by their GitLab account, so they sign in with GitLab or save their GitLab
token in **Settings**.

Approving creates the project **with the approver's own GitLab token**: a private project, initialized with a README
on `main`. GitLab's default branch protection then applies to `main` as usual. So the approver needs the Maintainer or
Owner role in the requested group. Before creating it, the app checks with that token that the group has no project with
the same name or address (ignoring case) and no sub-group with the same address. If it does, nothing is created and the
request keeps waiting to be rejected with remarks. If GitLab refuses, the request shows *Creating failed* with GitLab's
message, the project admins are emailed, and anyone on the team can approve it again. The requester is emailed when the
project is created (a confirmation with the steps to push their code to a `feature` branch, also shown on the request
page), or when the request is rejected (with the remarks).

Each project admin's email comes from their SecureFix profile (Windows or GitLab sign-in), else from their GitLab
profile: their public email, or their primary email when the administrator saving the list is a GitLab administrator.
People with no email found are flagged on the page. They can still approve, but aren't emailed.

## Email

Notifications go through your SMTP relay, set under **Administration › Email** (the `VT_SMTP_*` variables in `.env`
are the defaults): server, port, connection (StartTLS, SSL/TLS or none), optional username and password, From address,
and the SecureFix address used for links in emails (empty: `VT_PUBLIC_URL`, else the address the request came in on).
TLS certificates are checked with `VT_CA_BUNDLE`. **Send test email** checks the saved settings. Emails are sent in the
background; a failure is logged in the web container's log and never blocks a request. With no server set, email is
off and the pages say who wasn't emailed.

## Windows sign-in

Administrators set it up under **Administration › Windows sign-in**:

| Field | Example | Notes |
| --- | --- | --- |
| Server URL | `ldaps://dc01.corp.example.com:636` | Or `ldap://…:389` with StartTLS. The certificate is checked against `certs/ca.pem` |
| Domain | `corp.example.com` | UPN suffix; used when there is no service account |
| Base DN | `DC=corp,DC=example,DC=com` | Where accounts are searched |
| Service account | `CN=svc-securefix,OU=Service Accounts,…` | Read-only account to look users up (recommended); password stored encrypted |
| User filter | `(&(objectCategory=person)(objectClass=user)(sAMAccountName={username}))` | Default |
| Allowed group | `CN=AppSec Triage,OU=Groups,…` | Optional; nested membership counts |
| Admin group | `CN=AppSec Admins,OU=Groups,…` | Optional; sets the role at every sign-in |

**Test saved settings** checks the connection, the service account and, optionally, one account and its groups. A
local account always wins over a Windows account with the same username.

## Fix validation

The app can run up to three commands per GitLab project on each proposed fix. They run in a copy of the patched
checkout, inside the worker container. The page that set them was removed from the app; commands saved there earlier
still run, and without commands fixes are simply not validated (the job page then says nothing about validation):

| Step | Example | Passes when |
| --- | --- | --- |
| Build | `mvn -q -DskipTests package` | exit code 0 |
| Tests | `pytest -q` | exit code 0 |
| Re-scan | `semgrep scan --metrics=off --config /opt/rules --error {files}` | exit code 0, i.e. the finding is gone |

`{files}` becomes the changed files.

The worker image contains Python, git and semgrep, but not your projects' toolchains (JDK, Maven, Node, .NET…). To
build and test those projects, extend the image on the build server before exporting:

```dockerfile
FROM vulntriage:1.0.0
USER root
RUN apt-get update && apt-get install -y --no-install-recommends openjdk-17-jdk-headless maven && rm -rf /var/lib/apt/lists/*
USER vt
```

Dependencies the builds download (Maven, npm, pip packages) must come from your internal mirrors. Set those up
through the toolchain's usual config files in the image.

These commands, and the projects' tests, run in the worker container, which has network access to GitLab and vLLM.
Keep that container on its own host or network segment.
