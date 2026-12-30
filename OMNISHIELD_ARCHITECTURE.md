# CIPHERX OMNISHIELD — Enterprise Architecture

## Product contract

CIPHERX remains an Android-first control application backed by a separate HTTPS service. The Android app is the operator console; the backend is the policy, orchestration, evidence and integration control plane. The system is designed for one owner/operator and explicitly enrolled enterprise assets.

"Fully autonomous" means the Master AI may continuously classify requests, plan work, delegate to registered specialist roles, summarize evidence, monitor approved telemetry and recommend remediation. It does **not** mean unrestricted authority. Every asset is enrolled, every security engagement has a bounded scope and expiry, and every external or destructive action is blocked until the applicable owner approval is recorded.

## System topology

```text
Android App (Jetpack Compose)
  ├── Master AI chat / task inbox
  ├── Asset & device inventory
  ├── Engagements / approvals
  ├── Security findings / incidents
  ├── Specialist roster / learning review
  └── Audit & reports
          │ HTTPS + bearer session credential
          ▼
FastAPI Control Plane
  ├── Authentication & authorization
  ├── Engagement / scope / expiry policy
  ├── Master Orchestrator (plan and route)
  ├── Specialist role registry
  ├── Asset inventory
  ├── Fraud / incident triage
  ├── Evidence and findings store
  ├── Human approval queue
  ├── Learning candidate store
  └── Immutable-style audit event trail
          │
          ├── PostgreSQL (production)
          ├── Model provider adapter (server-side secrets only)
          ├── Endpoint connectors (explicitly enrolled devices)
          └── Isolated lab connector (future; disabled by default)
```

## Trust boundaries and autonomy

| Capability | Default behavior | Gate |
|---|---|---|
| Chat, explain, summarize, classify | Automatic | Authenticated operator |
| Draft plans and reports | Automatic | Authenticated operator |
| Inventory registered assets | Automatic metadata workflow | Asset owner/enrollment |
| Review submitted evidence | Automatic analysis | Evidence provenance |
| Passive device posture telemetry | Only from enrolled connector | Device enrollment and OS permissions |
| Security assessment | Plan first; safe read-only checks only after integration | Approved, unexpired engagement and exact asset binding |
| Block account, isolate endpoint, revoke access, change firewall | Recommendation only | Explicit per-action approval and connector authorization |
| Exploit, persistence, credential collection, stealth, uncontrolled remote shell | Not supported | Prohibited |
| Learn from task outcomes | Store candidate lesson | Human review before policy/model change |
| Create specialist role | Register role and scope | Owner policy; no arbitrary executable code |
| Build application | Generate code and run isolated tests | Owner approval before deployment/signing |

## Backend implementation in this branch

The existing API remains in place. The new `omni.py` router adds:

- `GET /v1/omni/status` — OMNISHIELD operational counters.
- `GET/POST /v1/omni/assets` — register and list explicitly owned/enrolled assets.
- `GET/POST /v1/omni/agents` — list specialist roles and register a specialist role (registration does not grant code execution).
- `GET/POST /v1/omni/tasks` — create and list governed plans. Tasks remain `queued_review`; no scanner, exploit or remote command is executed.
- `GET/POST /v1/omni/lessons` — store learning candidates for human review; no automatic policy mutation.

Security review tasks require an approved, unexpired engagement and an asset registered to that same engagement. Device posture, fraud triage and incident response tasks require a registered evidence source. All routes require the existing backend bearer token and write audit events.

## Data model

- `engagements`: owner, explicit scope, rules of engagement, expiry and approval.
- `omni_assets`: owner, asset type, stable identifier, optional engagement and enrollment state.
- `omni_agents`: specialist role registry; not a dynamic code execution system.
- `omni_tasks`: objective, type, asset, engagement, plan and review status.
- `omni_lessons`: candidate lessons, source task and review status.
- `findings`, `operation_plans`, `audit_events`: existing evidence and audit records.

SQLite is suitable for local development and automated tests. Use managed PostgreSQL, backups, restricted database credentials and retention controls for enterprise deployment.

## Android client integration

The existing Android app remains the only user-facing application in this project. Add screens backed by the OMNISHIELD endpoints:

1. Command Center — status and task queue.
2. Assets — enrolled device/service inventory.
3. Master AI — planning and evidence analysis.
4. Engagements — scope and expiry approvals.
5. Security Operations — findings and incident triage.
6. Specialist Agents — role registry and task assignments.
7. Learning Review — candidate lessons awaiting owner review.
8. Audit & Reports — traceable records and exports.
9. Settings — HTTPS endpoint, session credential and device enrollment.

Do not request broad Android permissions by default. Add only permissions needed by a disclosed feature; explain them in-app and keep device telemetry visible to the device owner. Android app is not a covert monitor and cannot inspect arbitrary devices without an installed, authorized connector.

## Production deployment requirements

- HTTPS only; secrets stored in the hosting provider's secret manager.
- Replace the single shared bearer token with per-user identity, short-lived sessions, role-based access control and MFA before enterprise rollout.
- PostgreSQL with automated backups, encryption at rest and tested restore.
- Rate limits, request size limits, structured redacted logs and alerting.
- Signed device enrollment, revocation and connector health checks.
- Network egress allowlists and isolated execution workers for any future code/build sandbox.
- Approval records must bind actor, action, asset, scope, expiry, timestamp and reason.
- Separate read-only, planning and action permissions.
- Security review, privacy review and incident-response runbook before production.

## Delivery status and acceptance

The existing repository's previous feature matrix records a working Android debug build and backend API tests, but no physical-device or production end-to-end verification. This branch adds backend inventory, task-planning, agent-role and reviewed-learning APIs plus unit tests. It does not yet deliver live endpoint telemetry, active scanning, dynamic executable agents, CCTV, Wi-Fi capture, autonomous containment, provider fallback, voice, PDF export or a production-signed APK.

Release acceptance must require: backend unit tests green; Android CI build green; physical Android install and login; live Android-to-backend E2E tests; PostgreSQL migration/backup restore test; authorization-expiry and cross-tenant tests; and a documented test of every enabled connector. Never label a feature complete until its acceptance test passes.
