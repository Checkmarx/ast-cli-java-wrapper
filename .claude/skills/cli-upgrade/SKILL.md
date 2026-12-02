---
name: cli-upgrade
description: Bump the bundled Checkmarx AST CLI in this Java wrapper to a given release (e.g. 2.3.70). Updates checkmarx-ast-cli.version, replaces the four LFS-tracked binaries, verifies the Maven build/tests, then commits, pushes the branch and opens a PR. Use when asked to update, bump, or upgrade the CLI version of the wrapper.
---

# Update bundled AST CLI version (Java wrapper)

Usage: `/cli-upgrade <cli-version> [branch-name]` (e.g. `/cli-upgrade 2.3.70`, no leading `v`). Without a branch name, a new branch is always created from `origin/main`.

## Rules (do not break)
- `checkmarx-ast-cli.version` and the binaries in `src/main/resources/` must change together.
- Four binaries: `cx.exe`, `cx-mac`, `cx-linux`, `cx-linux-arm`. All are tracked via Git LFS (`.gitattributes`); never commit them as plain blobs.
- Never pin a pre-release tag; confirm the release exists and is not a prerelease.
- The wrapper version is the `${ast.wrapper.version}` property (set at release time, `dev` in pom.xml). Do NOT bump it and do not change `pom.xml` unless a test failure requires a dependency change that the user approves.
- Never print or log secrets / `CX_*` env values.

## Steps

1. **Preflight**
   - `git lfs version` must work and `gh auth status` must succeed.
   - `git status --porcelain`: tracked files must be unmodified. If any tracked file is modified or staged, stop and ask the user; never stash, reset or discard on your own. Untracked files (e.g. `.claude/settings.local.json`, `.idea`) are left alone and must never be staged.
   - **Create the branch from main** (always, unless the user passed a branch name as a second argument):
     1. `git fetch origin`
     2. Branch name: `other/cli-<version>-update`. If it already exists locally (`git branch --list`) or on the remote (`git ls-remote --heads origin <name>`), stop and ask; never reuse, reset or overwrite it.
     3. `git checkout -b other/cli-<version>-update origin/main --no-track`
     4. Confirm with `git log --oneline -1` that HEAD equals `origin/main`.
   - Read the current value: `cat checkmarx-ast-cli.version`.
   - Verify the release: `gh release view <version> --repo Checkmarx/ast-cli --json tagName,isPrerelease,assets`. Stop if missing or prerelease. Tags have no `v` prefix.

2. **Version file**: write `<version>` to `checkmarx-ast-cli.version`, same newline style as the existing file.

3. **Binaries**: run `bash .github/scripts/update_cli.sh <version>` (needs `wget`, `unzip`, `tar`; on Windows use Git Bash). If `wget` is missing, fetch the same four assets with `gh release download <version> --repo Checkmarx/ast-cli -p "ast-cli_<version>_windows_x64.zip" -p "ast-cli_<version>_linux_x64.tar.gz" -p "ast-cli_<version>_linux_arm64.tar.gz" -p "ast-cli_<version>_darwin_x64.tar.gz"` into an empty temp dir and mirror the script's moves: `cx.exe` -> `src/main/resources/cx.exe`; `cx` from linux_x64 -> `cx-linux`; from linux_arm64 -> `cx-linux-arm`; from darwin_x64 -> `cx-mac`. Remove temp files.
   - Confirm `git status` shows exactly those four binaries plus the version file modified, and `git lfs ls-files` still lists the four (pointer files, not blobs). The four binaries must differ from each other.

4. **Verify**
   - `mvn -B clean install -DskipTests` must succeed (JDK 8+, Maven 3.6+).
   - `src/main/resources/cx.exe version` (Windows) should print `<version>`.
   - `mvn test` needs `CX_*` credentials in the environment; if unset, say tests were not run. If tests fail because of new CLI behavior (as `ResultTest.java` did in the 2.3.67 bump #502), report failures and propose a fix; do not edit tests silently.

5. **Commit**
   - Stage only named files: `checkmarx-ast-cli.version`, the four binaries, and any approved test fixes. Never `git add -A`.
   - Message: `Update cli version <version>`.

6. **Push** (invoking this skill is the user's authorization to push this branch and open the PR below, nothing more)
   - `git push -u origin <branch>`. Never force-push, never push to `main`/`master`, never push other branches. If rejected (LFS/auth), stop and report; do not retry with other flags.
   - Confirm LFS objects uploaded ("Uploading LFS objects").

7. **Create PR**
   - `gh pr create --repo Checkmarx/ast-cli-java-wrapper --base main --head <branch> --label cxone --title "Update checkmarx-ast-cli binaries with <version>" --body <body>`.
   - Body: "Updates checkmarx-ast-cli to `<version>`", old -> new CLI version, and build/test results (state clearly anything not run). No secrets or env values.
   - If the label is missing create the PR without it; if `gh` is not authenticated stop and report.
   - Do not enable auto-merge and do not merge. Return the PR URL.

## Report
Old -> new CLI version, files changed, LFS status, build/test results (and what was not run), pushed branch, PR URL.
