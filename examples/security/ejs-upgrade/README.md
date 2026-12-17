# Try this upgrade: the ejs 2.7.4 sample

A small Node project that depends on ejs 2.7.4, for walking Observer's "Try
this upgrade" from the finding to a clean scan by clicking. ejs 2.7.4 has two
known advisories: GHSA-phwq-j96m-2c2q (CVE-2022-29078, fixed in 3.1.7) and
GHSA-ghr5-ch3p-vcr6 (CVE-2024-33883, fixed in 3.1.10). The upgrade that
clears both is 3.1.10.

The project's files live in `make-sample.sh` as text, so this repository
never holds a vulnerable lock file. The script writes them into a new folder
and commits them with your own git name. It installs nothing and runs no
package.

## What you need

- Observer running with the security module and sandboxed terminals
  (`[terminal.sandbox] enabled = true`, Linux or WSL with bubblewrap).
- The local advisory database, accepted once on the Scanners card (or
  `observer security scan db accept`), so the scan finds the two advisories
  and the trial can check what the upgrade brings in.
- `npm` and `node` on your machine; the sandbox reaches only
  `registry.npmjs.org`.
- A git name and email (`git config --global user.name` and
  `user.email`).

## Steps

1. Make the sample:

   ```bash
   sh examples/security/ejs-upgrade/make-sample.sh ~/ejs-upgrade-sample
   ```

2. Open the dashboard, Code security, and scan the new project ("Scan now").
   Two findings for ejs 2.7.4 appear on the Findings tab.
3. Open the CVE-2022-29078 finding. The drawer's "Upgrade to" row reads
   3.1.10, with "3.1.10 fixes this and 1 other finding in ejs. 3.1.7 fixes
   only this one." (The other finding's own fix is already 3.1.10, so its
   words name only the finding it also clears.)
4. Press "Try this upgrade". The plan says the same and shows
   `npm install --save-exact ejs@3.1.10`. Tick the agreement and press "Run
   the trial". The trial installs, tests (`npm test`), applies the version,
   installs and tests again, and commits in a sandbox copy. Expect "Build and
   tests gave the same result", "package-lock.json no longer holds ejs
   2.7.4." and what the upgrade brings in (ejs 3.1.10 adds jake and its
   dependencies), checked against the local database.
5. Under "What next", press "Apply to my folder" and confirm. The upgraded
   `package.json` and `package-lock.json` are in your folder as staged
   changes; your commits are as they were.
6. Press "Scan again" and confirm. When the scan ends the dialog reads "The
   last scan no longer finds this finding. No open finding for ejs remains in
   this project."

Instead of step 5 you can press "Create a branch" (default
`upgrade/ejs-3.1.10`, one commit in your git name) and then, with a GitHub
remote and `gh`, "Open a pull request". "Delete the trial's ref" removes the
internal `refs/observer/sandbox/<id>` the trial left; branches made from it
are kept. Closing and reopening the dialog shows the last trial with the same
buttons.

The sample's `npm test` runs `node test.js`, which renders two templates and
passes on ejs 2.7.4 and 3.1.10 alike. ejs 2.7.4 has an install script (it
prints a thank-you note); it runs only inside the sandbox, after you agree.
