---
name: relman
description: >-
  Unified zero-parameter entry point for ReleaseManager v2.0. Automatically infers
  Git repository coordinates, branch, PR/MR stack, HEAD SHA, git patch-id, and local
  excludes to run source checks (`check`), PR gates (`pr`), independent verification
  (`pass`), `/ketchup` sign-offs, and Andon governance.
---

# ReleaseManager Unified Workflow (`/relman`)

Use ReleaseManager cleanly without asking the user to manually look up repository URLs, SHA hashes, or `git patch-id` values:

1. **Infer Context Automatically:**
   - Read the active workspace's `git remote get-url origin` (or `.relman.yaml` if present) and current branch (`git branch --show-current`) to supply `{ forge, host, namespace, name }` in MCP calls.
   - When calling local CLI directly inside a Git repository, prefer the zero-parameter daily commands:
     - `relman check` — reviews local branch diff (`origin/<defaultBranch>...HEAD`) or uncommitted working-tree changes across all 7 layers while automatically skipping `.venv*`, `*.egg-info`, `third_party`, `workspaces`, `vendor`, `node_modules`, and `.relmanignore` / `.gitignore`.
     - `relman pr` — evaluates the current branch's open PR/MR stack gates (`relman pr --ui` opens the Web Dashboard, `relman pr --ketchup` adds a visuals-first sign-off briefing).
     - `relman pass` — records an independent verification verdict after running checks, automatically filling PR number, `headSha`, `patchId`, and `author` while still enforcing Segregation of Duties (`verifier != author`).

2. **Respect Core Governance Invariants:**
   - Check `relman_status` before risky merges or deployments; halt immediately if the global Andon cord is active.
   - Never let an author verify, approve, or countersign their own change (`verifierActor != authorActor`).
   - Respect non-bypassable `ProdPolicyLock` on `prod` and protected branches (`main`, `master`, `prod`, `production`, `release/*`).
   - Communicate with the user in the user's preferred language while keeping repository files, comments, commit messages, and PR/relman verification artifacts strictly in English.
