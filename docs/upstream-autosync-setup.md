# Upstream Autosync - One-Time Setup

This guide covers the manual setup required to enable the automated upstream sync workflow.

## Overview

The sync workflow (`.github/workflows/sync-upstream.yml`) automatically fetches changes from the upstream repository, runs a security audit (gitleaks, semgrep, bandit, osv-scanner, plus custom checkers and AI adjudication), opens a PR via GitHub, and auto-merges if the audit is clean.

**Critical requirement:** The workflow must use a fine-grained Personal Access Token (PAT) rather than the default `GITHUB_TOKEN`. Without the PAT, PRs opened by the workflow will not trigger CI checks or the Claude review - this breaks the entire safety gate. See "First-run verification" below.

## Setup Steps

### 1. Create Secrets

#### Create a fine-grained Personal Access Token

1. Go to GitHub Settings > Developer settings > Personal access tokens > Fine-grained tokens
2. Click "Generate new token"
3. Fill in:
   - **Token name:** `SYNC_PAT` (or similar; use this exact name below)
   - **Expiration:** Choose (12 months is typical for a service token)
   - **Resource owner:** Your account or organization
   - **Repository access:** Only select this repository
   - **Permissions:**
     - `Contents` - Read and write
     - `Pull requests` - Read and write
     - `Issues` - Read and write (required to open and find blocked-sync issues)
     - `Commit statuses` - Read and write (required to post the check status on the sync PR)
4. Copy the token (you will not see it again)

#### Store the PAT in repository secrets

1. Go to this repository > Settings > Secrets and variables > Actions
2. Click "New repository secret"
3. **Name:** `SYNC_PAT`
4. **Secret:** Paste the token from step 1
5. Click "Add secret"

#### Store the Anthropic API key

1. Go to repository Settings > Secrets and variables > Actions
2. Click "New repository secret"
3. **Name:** `ANTHROPIC_API_KEY`
4. **Secret:** Your API key from [console.anthropic.com](https://console.anthropic.com)
5. Click "Add secret"

### 2. Create GitHub Labels

Create three labels in this repository (Settings > Labels):

1. **`upstream-sync`**
   - Used to tag sync PRs and identify open sync issues
   - Color: Choose a distinct color (e.g., blue)

2. **`sync-conflict`**
   - Applied to issues when upstream changes conflict with local changes
   - Color: Suggest orange or yellow (warning color)

3. **`needs-review`**
   - Applied to sync PRs that require manual review (e.g., policy violations detected)
   - Color: Suggest red or purple (caution color)

### 3. Configure Branch Protection on `main`

1. Go to Settings > Branches
2. Under "Branch protection rules," click "Add rule"
3. **Branch name pattern:** `main`
4. Enable the following:
   - **Require a pull request before merging**
   - **Require status checks to pass before merging**
     - **Status checks that must pass:**
       - `Test Python (nhóm 1/4)` (and 2/4, 3/4, 4/4)
       - `Byte-compile, import, test JS`
       - `Windows, newest Python (server starts)`
       - Any other CI checks present
       - `Claude review` (from review.yml)
       - **Do NOT add `upstream-autosync` as a required check.** That status is only posted on sync branches by the sync orchestrator - regular PRs never receive it and would be permanently blocked.
   - **Require a pull request before merging:** 0 approving reviews (auto-merge is enabled)
   - **Allow auto-merge:** Enabled
   - **Automatically delete head branches:** Enabled
5. Click "Create"

**Why 0 approving reviews?** The sync PR has three checks (CI, Claude review, Security audit). Once all three pass, the PR auto-merges automatically. The owner makes the final decision by configuring which branches and which checks gate the merge.

### 4. Set Repository Workflow Token to Read-Only

1. Go to Settings > Actions > General
2. Under "Workflow permissions," select **Read repository contents and packages permission**
3. Uncheck "Allow GitHub Actions to create and approve pull requests"
4. Click "Save"

This prevents any workflow from creating PRs or performing destructive actions with the default `GITHUB_TOKEN`. The sync workflow uses the fine-grained `SYNC_PAT` instead, which has explicit permissions.

## First-Run Verification

Before relying on the automation, verify that the PAT is correctly configured and triggers the CI and review workflows.

### Trigger the workflow manually

1. Go to Actions tab > "Sync Upstream" workflow
2. Click "Run workflow"
3. Select branch: `main`
4. Click "Run workflow"

This creates a sync branch, fetches upstream changes, and opens a PR.

### Verify the PR shows all required checks

After the PR is created, check that it displays:
- **CI checks** (Test Python, Byte-compile, Windows)
- **Claude review** (from review.yml)
- **upstream-autosync** (from sync-upstream.yml - the security audit check)

If any of these checks are missing or stuck in "pending" state for more than 5 minutes, the PAT is likely not configured correctly.

### Confirm auto-merge behavior

Once all checks pass:
- If the upstream changes are clean (no security findings), the PR will auto-merge to `main`
- If the security audit flags issues, an issue will be created (assigned to the repository owner) and the PR will close

## Troubleshooting

### "PR opened but CI checks are not running"
- **Cause:** Using `GITHUB_TOKEN` instead of `SYNC_PAT`, or `SYNC_PAT` has insufficient permissions
- **Fix:** Verify that `.github/workflows/sync-upstream.yml` uses `GH_TOKEN: ${{ secrets.SYNC_PAT }}` and that the secret is set in repository settings

### "Claude review check shows a warning"
- **Cause:** `ANTHROPIC_API_KEY` is not set, or the secret is incorrect
- **Fix:** Verify `ANTHROPIC_API_KEY` is set in Settings > Secrets and variables > Actions

### "Security audit check never completes"
- **Cause:** The audit is running (normal, may take a few minutes), or there is an issue in `tools/autosync/`
- **Fix:** Wait a few minutes, then check the workflow run logs (Actions tab)

## Additional Notes

- The workflow runs on a schedule (see `cron:` in sync-upstream.yml), typically daily
- Sync PRs are tagged with the `upstream-sync` label for easy filtering
- If a sync PR encounters merge conflicts, the issue receives the `sync-conflict` label
- The security audit is a hybrid system: deterministic scanners (gitleaks, semgrep, bandit, osv-scanner) + custom checks + AI adjudication via Claude
- The audit only reads the sync branch as data; it never imports or executes upstream code
