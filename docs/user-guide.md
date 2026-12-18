# User guide

## 1. Sign in
If an administrator has turned on GitLab sign-in, choose **Sign in with GitLab**. You sign in on GitLab as usual
(with your AD account if GitLab uses it) and come back signed in. There is nothing to set up: the app uses your
GitLab account directly, and step 2 below is already done.

Sign in with a **Windows (Active Directory)** account once an administrator has set up Windows sign-in, or with a
**local account** an administrator created. The first account created on a fresh install becomes the administrator.
There is no self-registration after that.

Windows users get a profile on their first sign-in. Their password stays in Active Directory, so it can't be
changed or reset in the app. They can sign in as `jdoe`, `CORP\jdoe` or `jdoe@corp.example.com`.

The left menu has **Home**, **Analyze commit** and **History**; administrators also get an **Administration** group
(Local model, GitLab sign-in, Windows sign-in, Users). **Settings** holds your GitLab connection, the system status
and your password. The monitor/sun/moon button at the top switches between the **System**, **Light** and **Dark**
theme; the choice is remembered in your browser.

## 2. Connect GitLab (Settings)
*Not needed if you signed in with GitLab: Settings shows "Connected through Sign in with GitLab".*

When GitLab sign-in is turned on, Settings has no token form: if you're not connected, sign out and choose
**Sign in with GitLab**. Otherwise save a GitLab token: a personal, project or group access token, or an OAuth
token. It is checked against GitLab, then stored encrypted, and it is never shown again.

| Token scopes | Lets you |
| --- | --- |
| `read_api` + `read_repository` | analyze commits |
| `api` | also post analyses to issues, open fix merge requests and dismiss findings |

You need at least the **Developer** role on a project to see its vulnerabilities. Creating an issue needs
**Reporter**, and linking an issue to a vulnerability needs **Developer**.

## 3. Analyze a commit
On **Analyze commit**, pick a project, a branch and a commit. Each commit shows whether its SAST scan has finished,
how many findings it has, and whether it was already analyzed. Only scanned commits can be analyzed.

Choose the **severities to analyze**. Critical and High are checked by default. Findings of other severities are
listed as skipped and don't use the model. The browser remembers your choice.

Choose whether the model **thinks** before it answers. With thinking **on** (the default an administrator sets), a
reasoning model such as Qwen3 works through the code step by step first: this is slower and generates more tokens,
but is often more careful. With thinking **off** it answers directly and faster. The browser remembers this choice too.

**Start analysis** queues the job. The page follows its progress live, and you can **Cancel** it.

## 4. Review the results
The list shows each finding's severity, verdict, **confidence**, location, the **time** its analysis took ("Copied"
when it was copied from an earlier scan without asking the model) and its GitLab issue. The header shows whether
the model was thinking, and the summary shows the average time per analyzed finding.

A finding is copied from an earlier analysis of the same commit whenever that one finished it, in either thinking
mode, even if a later pipeline reported its trace differently. At another commit it's copied when its lines and the
code around them haven't changed.

The GitLab issue column shows **Posted #N** when this analysis (or the one it was copied from) was posted. It shows
**Issue #N** when only an earlier analysis of the same vulnerability was posted: the button then reads **Add to issue
#N** and adds this analysis as a comment on that issue.

Expanded, every finding shows:

- **Verdict**: *Real*, *False positive* or *Needs review* (the independent runs disagreed, or the deciding code
  wasn't in what the model saw);
- **Confidence**, the verdict of each independent run, the analysis time and the tokens the model generated;
- **Reasoning** and **evidence** (source, sink, mitigations);
- the **proposed fix** as a diff, with its validation output (build, tests, re-scan);
- **the code the model saw**: every excerpt and why it was included;
- a warning if the code contains text addressed to an AI or reviewer (treat that verdict with suspicion);
- a *Copied* tag, with a link, when the analysis was copied from an earlier scan;
- **How the runs saw it**, for *Needs review* (or whenever the runs disagreed): each run's verdict, confidence,
  source, sink, mitigations, reasoning and evidence side by side, so you can see where they differ;
- a *Reviewed* tag and who settled it, once a person confirmed or rejected a *Needs review* finding.

### "The file … wasn't analyzed"
A *Needs review* finding that says its file **isn't in the checkout**, **is empty** or **is over the 20 MB limit**
wasn't sent to the model. The reason is in the message:

- *isn't in the checkout of this commit*: the scanner's path doesn't match a file at that commit. Paths starting
  with `./` or `/`, absolute CI paths (`/builds/group/project/…`) and paths relative to a scanned sub-directory are
  found when exactly one file matches; the finding then notes the path it used. Otherwise check the scanner's
  path in the pipeline report.
- *is over the limit*: the file is larger than 20 MB. Smaller large files are analyzed from the lines around the
  finding (very long lines, as in minified code, are cut).

Such findings finished as *Needs review*, so **Retry failed** doesn't run them again: use **Run again**.

### Settling a *Needs review* finding
Read how each run saw it and check the cited lines (and *the code the model saw*: a missing file is a common reason).
Then choose one:

- **Confirm as real & generate fix**: the analysis runs again for this finding only. The model writes and validates
  a fix just as it does for a finding it judged real; triage isn't repeated. The fix then appears with an
  *Open fix merge request* button.
- **Mark as false positive**: records your decision. When the finding has a vulnerability record (default branch),
  it is also dismissed in GitLab with the model's reasoning as the comment.

Your decision becomes the verdict (the model's one is kept and shown), and it is copied to later scans of the same
code. A posted analysis says who confirmed it. The Excel report has a *Reviewed by* column.

## 5. Take action
| Action | Notes |
| --- | --- |
| **Post analysis to GitLab issue** | Comments on the finding's issue: the one linked to its vulnerability record, or one this app created earlier. If there is none, a confidential issue is created first (severity, location, scanner details), assigned to you. A finding with a vulnerability record gets its issue created from the vulnerability, as GitLab's own *Create issue* button does, so the issue shows *Created from vulnerability #N* (on a GitLab without that API the issue is linked to the vulnerability as related instead). Findings of pipelines on other branches than the default one have no vulnerability record, so their issue can't be linked; the message after posting says so. When an administrator has set a [security team](configuration.md#security-team), choose **Assign to me** or **Assign to security team** next to the button. With the security team, every team member is made an assignee: of the new issue, or added to the existing issue's assignees (the current ones stay), so each gets a GitLab To-Do. Each analysis is posted once; afterwards the button is disabled and the page links to the comment. A copied analysis counts as posted when the one it was copied from was posted. |
| **Post several at once** | Tick analyzed findings in the list (or the header box for all of them) and choose *Post N to GitLab issues*. Already-posted analyses can't be selected. The *Assign to* choice next to it applies to all of them. |
| **Open fix merge request** | New branch from the analyzed commit, one commit with the fix, MR into the analyzed branch. |
| **Dismiss as false positive** | Only for findings with a vulnerability record (default branch). Never automatic. |
| **Confirm as real & generate fix** / **Mark as false positive** | Only for *Needs review* findings; see *Settling a Needs review finding* above. |
| **Open vulnerability in GitLab** | Opens the vulnerability page, or the pipeline's security report on branches without a record yet. |
| **Retry failed** | Analyzes only the findings that failed, in the same analysis. The error says why: *Can't reach vLLM* (no connection), *vLLM sent nothing for N s* (vLLM stalled or was overloaded; long replies don't time out), *The code for this finding doesn't fit in the model's context* (lower *Code per finding* or *Max tokens per reply*, then use **Run again**: Retry failed keeps the analysis's code budget), or a reply that wasn't valid JSON. A stalled request was already retried once, and a prompt that was too long was already sent once more with less code. |
| **Analyze N selected** | Tick one or more *Failed* or *Skipped* findings (the **Failed** and **Skipped** filters and the select-all box help), then choose this to analyze just those, in the same analysis. Skipped findings include ones whose severity wasn't picked and ones already dismissed or resolved in GitLab. Every other result, post and merge request stays as it was. |
| **Run again** | Starts a new analysis of the same commit with the same thinking setting and the current *Code per finding* budget. Unchanged findings are copied; a new result from the model can be posted to the same issue. |
| **Run with thinking off / on** | Starts a new analysis of the same commit with the other thinking setting, to compare the two. This comparison only copies results made with its own setting, so the model really answers again. Any other new analysis copies unchanged findings from earlier analyses made with either setting (the same setting first); the *Copied* note says when the result was made with the other one. |

Every action is recorded on the finding with who did it and when.

### Comparing thinking on and off
Open an analysis and choose **Run with thinking off** (or **on**). Then compare the two analyses: the verdicts and
confidence in the list, the *avg time per finding* tile, and the time and tokens of each finding. **History** shows
each analysis's thinking setting, and the Excel report has *Model thinking* and *Analysis time* on the Summary sheet and
*Analysis time (s)* and *Tokens generated* per finding.

To compare **code budgets**, an administrator changes *Code per finding* under **Administration › Local model** and then chooses
**Run again**: the new analysis uses the new budget and asks the model again. Findings whose code already fit the
old budget get exactly the same prompt, so their earlier result is reused. The header, History and the Excel
report show each analysis's budget.

The time is wall-clock time for the whole finding: every triage run, waiting for a free slot on vLLM, and the fix with
its validation. Compare analyses run while vLLM was similarly busy.

## 6. Shared analyses
### Findings across projects

On **Home**, click **Real vulnerabilities** or **Need human review** (or choose **Findings** in the left menu). The
page lists those findings from all your analyses, across projects:

- **Each vulnerability once**, from its most recent analysis. When a later analysis judged it differently (for
  example *False positive*, or a person reviewed it), it moves to that list. Home counts the same way.
- **To do** (the default) shows the ones nothing was done about yet. **Handled** shows the ones posted to a GitLab
  issue, fixed by a merge request, or dismissed, from any analysis of the vulnerability and by anyone. **All** shows
  both.
- **Mine**, **Shared with me** and **Everyone** (administrators) work as on History, and so does *Search by project*.
  The list is sorted by severity, then newest, 25 a page.
- **Open** takes you to the finding in its analysis, opened and highlighted, to post it, open a fix merge request or
  settle it. *‹ Back to …* at the top returns to the list.

**History** has three tabs:

- **Mine**: analyses you started.
- **Shared with me**: analyses other people ran on projects where you are **Developer or higher** in GitLab. That
  is the same role GitLab requires to see a project's vulnerabilities. Your role is checked with your own GitLab
  token, so you need to have saved one.
- **Everyone** (administrators only): every analysis in the app.

On each tab, **Search by project** keeps the analyses whose project path contains what you type (the list suggests
the projects on that tab). The list shows 25 analyses a page, newest first, with **Previous** and **Next** below it.
The **By** column shows the name of the person who started the analysis (from Windows or GitLab sign-in), or their
login when the app has no name for them.

Someone else's analysis opens **read-only**. You can see every result and download the Excel report, but you can't
post analyses, open fix merge requests, dismiss findings, or cancel or retry the analysis. Only the person who started
an analysis can do that, and that applies to administrators too. To act on findings yourself, choose **Run again**:
it starts your own analysis of the same commit. Unchanged findings are copied, and analyses already posted stay
marked as posted, so nothing is posted twice.

## 7. Excel report
**Download report (Excel)** is on the analysis page and on each row of the **History** page. The workbook has:

- a **Summary** sheet: project, branch, commit, who ran it, totals per verdict and a severity × verdict table;
- a **Findings** sheet with one row per finding: severity, verdict, confidence, CWE, location (linked to the file at
  the analyzed commit), GitLab issue, vulnerability link, whether it was posted (by whom and when), the proposed fix
  and its validation, fix MR, dismissal, *copied from*, scanner, status, reasoning and errors.

Columns are filterable and colour-coded. A running analysis downloads its current state.

## 8. Request a new GitLab project
`main` is protected in GitLab, so a project created by a Developer ends up without it. Ask for the project here instead:

1. Open **Projects › Request a project** and choose the group or sub-group from the dropdown. It lists the groups
   where you're Developer or higher, as soon as you click it; type to search for more. Enter the project name and a
   **description** (required: the project admins decide on it, and it becomes the project's description in GitLab).
   The page shows the project's address, e.g. `dev/apps/billing-api`.
2. **Send request**. The address is checked first: if GitLab already has a project with that name or address in the
   group (in any case), or a sub-group with that address, pick another name. The project admins are emailed who asked,
   the group, the name, the address and the description. The request is listed under **Projects › Project requests**,
   where you can also cancel it while it waits.
3. When a project admin approves, the project is created with a README on `main`, which GitLab protects. You're emailed
   a confirmation with the steps to push your code, and the request page shows them too:
   - **Code that isn't a git repository yet**: clone the project, `git checkout -b feature`, copy your files in, then
     `git add -A`, `git commit` and `git push -u origin feature`.
   - **An existing git repository**: add the project as `origin`, `git fetch origin`, `git checkout -b feature`,
     `git merge origin/main --allow-unrelated-histories`, and `git push -u origin feature`.
4. Open a merge request from `feature` into `main`; the email and the page link to it.

If the request is rejected, you're emailed the project admin's remarks, with a link to send a new request.

**Project admins** see a count of waiting requests next to **Project requests**. The email about a new request has
**Approve** and **Reject** buttons. They open the request in SecureFix (after signing in, if needed) with that decision
ready: nothing is decided until you confirm on the page, so a mail scanner opening the link can't approve anything.

- **Approve and create the project** creates it with your own GitLab token, so you need Maintainer or Owner in that
  group. Just before creating it, the app checks again that no project with that name or address (in any case), and no
  sub-group with that address, exists in the group. If one does, nothing is created and the request keeps waiting; the
  page warns about it and Approve is disabled. Reject it with remarks instead.
- **Reject the request** needs remarks, which are emailed to the requester.

If GitLab refuses to create the project, the request shows *Creating failed* with GitLab's message, the project admins
are emailed, and it can be approved again.
