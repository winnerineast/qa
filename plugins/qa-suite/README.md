# QA Suite Plugins (Three Deployment Profiles)

The `QA` monorepo ships three cleanly separated plugin profiles so teams only install the surface matching their runtime:

| Profile | Plugin Name | Who Should Install | Included MCP Servers |
|---|---|---|---|
| **Full-Suite** | `qa-suite` | Developer workstations running both `testagent` and `relman` | `testagent` + `relman` (routed via unified QA governance) |
| **Gate-Only** | `relman` | Release managers, compliance reviewers, and SGTS/air-gapped environments | `relman` only |
| **Lab-Only** | `testagent` | QA engineers and AI/RAG developers testing repos locally without Forge/SGTS workflows | `testagent` only |

## Install Commands

### Claude Code
```bash
claude plugin marketplace add https://github.ibm.com/ling-li2/QA.git
# Choose one profile:
claude plugin install qa-suite
# OR:
claude plugin install relman
# OR:
claude plugin install testagent
```

### Antigravity (AGY)
- **Gate-Only**: `relman install` (from `packages/relman`)
- **Lab-Only**: `testagent install-plugin --agent agy` (from `packages/testagent`)
- **Full-Suite**: stage `plugins/qa-suite/antigravity` into your Antigravity plugins directory alongside `relman` and `testagent` CLIs on `PATH`.
