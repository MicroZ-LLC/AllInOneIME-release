# AllInOneIME-release

## 1. What this is

This repository builds, signs, notarizes and publishes AllInOneIME releases in GitHub Actions. One workflow,
`release.yml`, runs five jobs: plan → build → sign [click 1] → verify → ship [click 2]. The app's code runs only in
jobs with no secrets and no permissions. The environment `1-sign-rc` holds the Developer ID identity and the notary
key. The environment `2-ship-to-all-users` holds the manifest key and the release App key. Every public fact the jobs
check (team, certificate, keys' public halves, file lists) is in `pins.json`. `test.yml` runs the offline tests.

Plan decides each repository's Quality gate by its gate job, that job's check run and the jobs `pins.json` requires by
name. The app's run must also be a success itself (`app_run_must_succeed`: true). The Core's run may end as `failure`
(`core_run_must_succeed`: false), because its Linux and Windows jobs only warn. A cancelled or unfinished run is
always refused.

## 2. Your rules

- Approve only on GitHub Mobile.
- Click 1 when the assistant told you it dispatched that version.
- Click 2 only after your trial, and only on the run number the assistant named when it installed the RC
  ("Installed AllInOneIME <v> (build <b>) from run <N>").
- If two requests show different run numbers, approve only the newest.
- Reject is always safe.

## 3. One-time setup

| # | Action | How |
|---|---|---|
| 1 | Create the assistant's account and sign it in | github.com/signup (passkey on your phone); then github.com/login/device, signed in as the assistant, and enter the code the assistant shows (the assistant starts it with `gh auth login -h github.com -p https -s workflow -w`: without the workflow scope it cannot open the pull request of action 7) |
| 2 | Create this repository | github.com/organizations/MicroZ-LLC/repositories/new: AllInOneIME-release, Public, "Add a README file" → Create |
| 3 | Create the release App | Org → Settings → Developer settings → GitHub Apps → New GitHub App: name "AllInOneIME Release"; homepage https://github.com/MicroZ-LLC/AllInOneIME-release; Webhook: off; Repository permissions: Contents Read and write, Workflows Read and write; "Only on this account" → Create. Then "Generate a private key". Then Install App → MicroZ-LLC → Only select repositories → AllInOneIME. Tell the assistant the App ID (action 8 needs it), the Client ID and the App's name (they go into `pins.json`) |
| 4 | Create the notary key | appstoreconnect.apple.com → Users and Access → Integrations → Team Keys → "+": name "AllInOneIME CI notary", access Developer → Download. Tell the assistant the Key ID and the Issuer ID. The assistant fills all four values into `pins.json`, gets a new sign-off of that commit and opens the pull request |
| 5 | Keep the claude App out of new repositories | Org → Settings → GitHub Apps → claude → Configure → "Only select repositories": AllInOneIME, AllInOneIME-Core, AllInOneIME-languages, AllInOneIME-plugins, AllInOneIME-Windows → Save |
| 6 | Export the signing identity | Keychain Access → login → My Certificates → "Developer ID Application: MICROZ LLC (9SR8N3UD5Y)" → Export → Desktop/devid.p12, with a new long password (keep it in your password manager) |
| 7 | Merge the first content | Open the assistant's pull request. If GitHub asks, click "Approve and run". Check: tests green, the reviewer's sign-off names the pull request's last commit. "Merge pull request" |
| 8 | Run the setup | Terminal: `export GH_CONFIG_DIR="$(mktemp -d)"`; `gh auth login -h github.com -p https -s admin:org,repo,workflow -w` (the page must show your own account, not the assistant's; if the script says that gh is logged in as another account, do this login again); `git clone https://github.com/MicroZ-LLC/AllInOneIME-release.git "$(mktemp -d)/rel" && cd "$_"`; `./setup/owner-setup.sh --expect-commit <main's commit from github.com> --owner melatonin98034 --assistant <assistant> --release-app-id <App ID>`; read the list; type `y`. It ends with the audit: every line must say PASS or UNVERIFIABLE. Each UNVERIFIABLE line names the page to open and what to look for there. This also invites the assistant into the organization (as a member it can read all its repositories; it takes one seat) and to the repositories it writes to. The assistant accepts these invitations after action 9 |
| 9 | Store the secrets | Same Terminal: `./setup/owner-setup.sh --phase secrets --expect-commit <same> --owner melatonin98034 --assistant <assistant> --release-app-id <App ID> --p12 ~/Desktop/devid.p12 --notary-p8 ~/Downloads/AuthKey_<ID>.p8 --app-pem ~/Downloads/<file>.pem`; type the p12 password when asked. It is tried on the file before anything is stored. If you have to store one key again later, give only that file. Then tell the assistant: it runs `gh auth switch -u <assistant>` and checks `gh api user -q .login` (why: below the table), and accepts the invitations of action 8, the organization's last |
| 10 | Check the two environments | github.com → AllInOneIME-release → Settings → Environments → each: reviewer melatonin98034; "Prevent self-review" on; "Allow administrators to bypass configured protection rules" off (untick, Save); deployment branches: `main` only |
| 11 | Remove your credentials from the assistant's machines | github.com → Settings → SSH and GPG keys: delete the keys of the computers the assistant works on. Settings → Applications → Authorized OAuth Apps → GitHub CLI → Revoke |

Why the assistant switches its account back after action 9: the login of action 8 replaces the active account of the
whole Mac, even with a temporary `GH_CONFIG_DIR` (`gh` keeps the tokens in the keychain). A release dispatched by your account
could not be approved by you, because self-review is blocked. `gh api user -q .login` must print the assistant's login.

## 4. Each release

Before the dispatch (R is the app's release commit, C the Core commit it pins):

- The pushes' Quality gate runs on both release branches have finished green on exactly R and C (section 1 says what
  green means for the Core). A cancelled run is refused: start the workflow again on that commit ("Re-run all jobs" on
  the push's run; a run started by hand does not count).
- The app pins the tip of the Core's release branch.
- Neither branch moves until ship is done (the Core's: until plan has passed).

Click 1 about 50 minutes after the dispatch. The assistant installs the RC and tells you the run number. Try it.
Click 2. About 10 minutes later the release is public; the assistant updates the website.

## 5. When something fails

| Failed where | State left | What to do | Click? |
|---|---|---|---|
| plan | nothing | the assistant fixes the cause and dispatches again | no |
| build | nothing signed | new dispatch (re-runs are refused) | click 1 on the new run |
| sign, before the upload (also notarization) | no candidate | infrastructure: re-run failed jobs; content: new commit, new dispatch | click 1 again |
| sign, after the upload | a candidate; the job failed | new dispatch | both |
| verify | a candidate, unused | infrastructure: re-run verify; content: new dispatch | content: both |
| you reject | the run ends | the assistant deletes its artifacts; new dispatch after the fix | both |
| no click for 30 days | the run fails | new dispatch | both |
| a newer run exists | ship refuses on the older run | approve the newest run only | — |
| ship, before publishing | nothing public; maybe a partial draft of the release App | cause outside the code: re-run ship (it repairs the draft); cause in the code, or another version shipped since plan: new dispatch | click 2 again |
| ship, the publish request failed (exit 10, "may have been applied") | still a draft, or unknown (it may be public): the log says which. If ship saw it public, it went on to the post-check (exit 4 if that failed) | re-run ship: it reads what is there, then checks and polls; do not change the website before ship succeeds | click 2 again |
| ship, post-check failed (exit 4) | release public; previous release Latest again if the log says so | the version is burnt (a writer may have changed the draft: section 6); ship the next version; the website was not changed | new run |
| ship, poll timeout (exit 5) | release public and correct | re-run ship (it publishes nothing again: checks and polls) | click 2 again |
| ship, stray draft by someone else (exit 3) | nothing published | delete that draft; re-run ship | click 2 again |
| plan or ship, the version is already published (by someone else, not this candidate, or ship could not read it) (exit 3) | that release is public; at ship, the previous release is Latest again if the log says so | the version is burnt: you decide; ship the next version | new run |
| website update | old manifest live | the assistant re-runs the site's deploy | no |
| bad release in users' hands | users on the bad version | the site goes back to the previous manifest; never deploy the bad version's manifest again (`release.py status` cannot tell this from a first deployment); ship a fixed next version | new run |

Exit codes: 0 done, 1 check refused, 2 bad input, 3 needs a human, 4 post-publish check failed, 5 poll timeout, 10
API or tool error.

A re-run of ship always repeats its re-check, the manifest build and the manifest signing (the same bytes), and
mints a new App token, before publishing resumes from what GitHub holds. So it needs what those steps need (the
secrets, the live manifest, the changelogs at R).

## 6. Not covered

- The signing keys are still in the login keychain of the computer that made the earlier releases, until you delete them. Until then the assistant can sign
  outside GitHub.
- The assistant controls the RC install you try.
- Malicious code that passes review and your trial.
- The website's writers can hold updates back (an older manifest; never a downgrade).
- The assistant can cancel runs and delete artifacts.
- Rejected RCs stay signed apps. Releases 0.7.8 and earlier can still be changed.
- GitHub, Actions, Sigstore, Apple's notary service and your phone are trusted.
- A writer of the app repository can change a draft before it becomes public (SPEC-4 2.2 item 10; you accepted this
  for 0.7.9 on 2026-12-18). What can happen: every account with Write on AllInOneIME (the assistant, the claude App,
  any other writer) can edit the release App's draft: replace the DMG or another asset (the notes are written again
  by the publish request, and the post-check requires the DMG's SHA-256 line in them). GitHub cannot make the
  publish request conditional, so a change made between ship's last read and its publish request becomes public. How you see it: the post-check fails (exit 4), the previous release is made Latest again (the log
  says whether that worked), and the website is not changed, so no update and no website download points to the
  changed release. What is left: the release is public and immutable, so the replaced DMG stays downloadable at its
  URL (`https://github.com/MicroZ-LLC/AllInOneIME/releases/download/v<v>/AllInOneIME-<v>.dmg`). What you do: that
  version number is void; never use it again; publish the next version (new dispatch, both clicks). From 0.8.0,
  releases go to a repository only you write (section 10).

## 7. Break-glass

If Actions is down for days: wait. If you cannot wait, use the manual checklist in the app's README on the computer that
made the earlier releases (the keys are still there in v1).

## 8. Changing the pipeline

A PR into `main` from the assistant; tests green (`bash tests/run-all.sh`); a sign-off by an independent non-Claude
reviewer naming the PR's last commit; you merge. A change to `pins.json` says why.

## 9. Certificate renewal

The Developer ID certificate expires 2027-02-01. Before 2027-01-20: a new certificate, the profile updated; the
assistant updates `pins.json` and the app's profile (a pull request, section 8); then action 9 again, from a fresh
clone and with your own `gh` login as in action 8, with only `--p12` and the new file; then the assistant switches
its account back, and you revoke the login as in action 11.

## 10. Next: a releases repository

Planned for 0.8.0; not built yet. 0.7.9 is the transition release: its updater also accepts downloads from
`https://github.com/MicroZ-LLC/AllInOneIME-releases/releases/download/` (Core's new `releasesRepositoryPath`;
`releasesPath` is unchanged). From 0.8.0, releases are published to `MicroZ-LLC/AllInOneIME-releases`: you are its
only collaborator (no other writer, no claude App), the release App is installed only there (Contents: Read and
write; removed from AllInOneIME), and immutable releases and the ruleset "Tags" (only the release App creates tags)
are on. Then no writer of AllInOneIME can change a draft before it is public (section 6). What changes then, by a
pipeline PR you merge before 0.8.0:

- `pins.json`: `release_download_prefix` and `release_page_prefix` name the releases repository; a new pin names
  the repository ship publishes to (today `repos.app` is both the source and the target); `release_app.repository`.
  The manifest check's download rule (`relcore/manifest.py`, the updater's rule) accepts the new path.
- The release target: the App token in `release.yml` is for `AllInOneIME-releases` only (no Workflows permission);
  publish, plan's and ship's version checks and `release.py status` read and write releases there. The tag `v<v>`
  points at a commit of the releases repository, not at R (R is not in it), so publish and the post-check stop
  comparing the tag with R; R stays bound by `sign-info.json` and the notes.
- Setup and audit: immutable releases, the ruleset "Tags" and the App's installation move to the new repository.
- The site Worker: `/download` redirects to
  `https://github.com/MicroZ-LLC/AllInOneIME-releases/releases/download/v<version>/AllInOneIME-<version>.dmg` from
  0.8.0 on (0.7.9 and earlier stay in AllInOneIME), so it changes together with 0.8.0's site update.

Users still on 0.7.8 or earlier when 0.8.0 ships cannot update to it (their app refuses the new URL); they download it
from the website. So leave time between 0.7.9 and 0.8.0.

## 11. Probe P2 at first use

The probes are SPEC-4 section 8 (P1–P10); results go to `probes.md`. Review finding 10 adds four items to P2. The
assistant runs them after setup, as its own account (a writer of AllInOneIME), on a draft that another account made
(the release App's draft left by a failed ship, if there is one; else a draft `probe-y` with one asset that you or
the claude App make), and writes every result to `probes.md`. A ship re-run repairs a probed App draft. A probe
release is a prerelease, never Latest, and is deleted after.

| P2 item | Expected | If not |
|---|---|---|
| publish a new draft of its own with a new tag `probe-x`; delete the draft (as before) | refused | the Worker still guards `/download`; add "Latest on GitHub can be set by writers" to section 6 |
| upload an asset to the other account's draft, then delete that asset | allowed (confirms section 6) | the risk is smaller than section 6 says; section 10 still applies |
| delete an asset of the other account's draft | allowed (confirms section 6) | same |
| edit the notes of the other account's draft | allowed (confirms section 6) | same |
| publish a draft of its own on a tag that already exists and has no release (skip if there is none) | allowed: the ruleset "Tags" limits creation only | a writer cannot publish on an existing tag either; record it |
