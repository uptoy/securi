# Cloud Run cleanup prerequisites — read-only check (2026-12-13)

> **【履歴】** 本書は `securi-oss-audit-v2/` の時点記録（履歴コーパス）です。現行の主張は [docs/INDEX.md](../docs/INDEX.md) の正本で確認してください。承認状態は [APPROVAL-REGISTRY](../docs/operations/APPROVAL-REGISTRY.md)、インフラの数値は [INFRASTRUCTURE](../docs/operations/INFRASTRUCTURE.md) が正本です。本文の数値や主張は、記録された時点のものとして読んでください。

Scope: legacy GCP resources only. Current production is the Sakura VPS
(`https://securi.aigent-works.com/`). Nothing in this file authorises or
executes a deletion. All commands below are read-only (`list` / `describe`
/ `get-value`). Deletion commands appear only inside the approval procedure
(§4) and were **not** run.

## 1. gcloud prerequisite — PASS (no blocker for read-only inventory)

Verified 2026-12-13 with no mutations:

```bash
gcloud --version
# Google Cloud SDK 586.0.0 / core 2026.09.20 / bundled-python3 3.14.7
which gcloud
# /opt/homebrew/bin/gcloud

gcloud auth list
# ACTIVE  ACCOUNT
# *       u24to45y@gmail.com

gcloud config list
# [core] account = u24to45y@gmail.com
#        project = aigent-ace          <-- see caveat below
#        disable_usage_reporting = True
```

Caveat (must handle in every command): the default `core/project` is the
short name `aigent-ace`, which the Billing Budgets API rejects as
"Project aigent-ace has been deleted" (`USER_PROJECT_DENIED`). The real
project is `aigent-ace-1787626221131` (number `264012735928`, `ACTIVE` per
`gcloud projects describe`). Every inventory command in §3 therefore pins
`--project=aigent-ace-1787626221131` explicitly. With that pin, reads
succeed. Do not "fix" the default project as part of cleanup without a
separate decision — it is config drift, not a cleanup blocker.

Auth is sufficient for read-only inventory of Artifact Registry, Cloud
Run, Scheduler, and Billing Budgets. No `gcloud auth login`, no component
install, and no mutation was performed for this check.

## 2. What the in-tree docs say

### Artifact Registry — 74 versions / ~664 MB

All sources agree; live inventory (§3) reproduces the counts exactly:

- `RESUME.md`（未追跡の参照先: `RESUME.md`） "旧Cloud Runの停止": `portfolio` holds
  ~664 MB; post-deletion inventory confirms **8 packages / 74 image
  versions**; scheduler jobs PAUSED; billing config was valid before
  deletion; **actual billed amount unconfirmed** (the one readable
  same-project BigQuery dataset, 192 tables, has no standard billing
  export; other-project export unknown).
- `REMAINING-2026-12-13.md`（未追跡の参照先: `REMAINING-2026-12-13.md`） §G: "Artifact
  Registry約664MB（8パッケージ・74版）の削除要否を判断します" +
  "停止中ジョブ定義、予算と支出上限設定の要否を判断します" +
  "最終実請求額を確認します（未確認）".
- `APPROVALS-PENDING.md`（未追跡の参照先: `securi-oss-audit-v2/APPROVALS-PENDING.md`） §8(h): cleanup is mostly
  done — 2026-12-13 the `portfolio` service + 8 auxiliary `portfolio-*`
  services were deleted after approval and disappearance + VPS 401 were
  confirmed. Remaining: repo `portfolio` (8 packages / 74 versions /
  ~664 MB), 2 PAUSED scheduler jobs, budget/spend-cap settings.
- `DEPLOY-GATES.md`（未追跡の参照先: `securi-oss-audit-v2/DEPLOY-GATES.md`） §(h): same status; registry
  deletion is **irreversible** (only same-digest rebuild recovers it,
  and some images currently cannot be rebuilt from the repo); keeping
  risks continued storage billing (amount UNKNOWN).
- `WAVE1-DELTA.md`（未追跡の参照先: `securi-oss-audit-v2/WAVE1-DELTA.md`）: old GCP closure (registry disposal,
  stopped Scheduler/budget disposition, final billing confirmation)
  still undecided.

Deletion history recorded in `RESUME.md`: `portfolio` service deleted
2026-12-13; Cloud Run Jobs = 0 after deletion; auxiliary 8 services
(`portfolio-browser-runtime`, `portfolio-crypto-fixture`,
`portfolio-retire-archive`, `portfolio-sandbox-canary`,
`portfolio-tls-protocol-fixture`, `portfolio-trivy-advisories`,
`portfolio-trivy-config`, `portfolio-trivy-sbom`) subsequently deleted;
VPS canonical URL still anonymous-401 after each step. At the
post-deletion inventory the 8 auxiliaries still referenced this repo;
they are now gone (live check §3 confirms 0 services).

### Budgets / spend cap — JPY 100/month, two settings

Live `gcloud billing budgets list` (billing account
`016C34-B6E1F2-84EDFC`, project `264012735928`) shows **two** budgets:

| Budget | Amount | Filter | Behaviour | Thresholds |
|---|---|---|---|---|
| `AIGENT ACE Cloud Run spend cap` (`0fe949f2-…`) | JPY 100/mo | Cloud Run service `152E-C115-5142`, `EXCLUDE_ALL_CREDITS` | `spendCap.outputState: CONFIGURED` (hard stop) | 50% / 80% / 100% CURRENT_SPEND |
| `AIGENT ACE project cost alert` (`dc28a7a3-…`) | JPY 100/mo | whole project, `INCLUDE_ALL_CREDITS` | notification only | 50% / 100% CURRENT_SPEND + 100% FORECASTED_SPEND |

Docs record a wording conflict to resolve before any redeploy:
`RESUME.md` calls the JPY 100 a notification budget in one place
("通知予算として記録…強制上限としては扱わない") and a `CONFIGURED`
spend cap in another; `poc/deploy/cloud-run/README.md` notes the
discrepancy explicitly ("通知用" vs "支出上限 CONFIGURED" —
confirm target/behaviour/lag in Console before redeploy). The live API
above settles it: **both exist** — one hard spend cap scoped to Cloud
Run, one project-wide notification alert. Artifact Registry storage is
outside the Cloud Run-scoped cap, so it can bill (or sit unconfirmed)
even with the cap in place.

## 3. Exact read-only inventory commands + live snapshot

Project: `aigent-ace-1787626221131` · Region: `asia-northeast1` ·
Repo: `portfolio` · Registry URI:
`asia-northeast1-docker.pkg.dev/aigent-ace-1787626221131/portfolio`

Run in this order. All are `list`/`describe` — safe to re-run any time.

```bash
PROJECT=aigent-ace-1787626221131
REGION=asia-northeast1
REPO=portfolio

# 0. Identity / project sanity (no mutation)
gcloud --version
gcloud auth list
gcloud config list
gcloud projects describe $PROJECT

# 1. Cloud Run — expect 0 services / 0 jobs (already deleted 2026-12-13)
gcloud run services list --project=$PROJECT --region=$REGION
gcloud run jobs list     --project=$PROJECT --region=$REGION

# 2. Artifact Registry — repo, packages, versions, sizes
gcloud artifacts repositories list --project=$PROJECT
gcloud artifacts repositories describe $REPO \
  --project=$PROJECT --location=$REGION
gcloud artifacts packages list \
  --repository=$REPO --project=$PROJECT --location=$REGION
# per package (repeat for each of the 8 names in the list output):
gcloud artifacts versions list \
  --repository=$REPO --package=<PACKAGE> \
  --project=$PROJECT --location=$REGION \
  --format="value(name,create_time)"
# count check:
#   gcloud artifacts versions list ... --format="value(name)" | grep -c sha256

# 3. Scheduler — expect 2 PAUSED jobs targeting the deleted service
gcloud scheduler jobs list --project=$PROJECT --location=$REGION
gcloud scheduler jobs describe portfolio-morning-resume \
  --project=$PROJECT --location=$REGION
gcloud scheduler jobs describe portfolio-midnight-stop \
  --project=$PROJECT --location=$REGION

# 4. Billing budgets — pin the billing account; do NOT use the default
#    short-name project (aigent-ace) or the first listed account.
gcloud billing accounts list
gcloud billing budgets list \
  --billing-account=016C34-B6E1F2-84EDFC --project=$PROJECT

# 5. Production untouched check (anonymous must stay 401)
curl -s -o /dev/null -w "%{http_code}\n" https://securi.aigent-works.com/
```

Live snapshot from this check (2026-12-13, read-only):

- `run services list` (asia-northeast1): **0 items** ·
  `run jobs list`: **0 items**.
- Repo `portfolio`: DOCKER / STANDARD_REPOSITORY, Google-managed key,
  created `2026-12-12T11:21:57Z`, updated `2026-12-13T03:28:16Z`.
  List view size **663.901 MB**; `describe` reports
  `Repository Size: 696.151MB` (API fields differ — docs' "~664 MB"
  matches the list view). Cleanup policies: keep 2 most recent `viewer`
  versions; delete `viewer` versions older than 7 days (604800s).
  Vulnerability scanning DISABLED (config API not enabled).
- Packages / versions: `viewer` 41 · `trivy-advisories` 9 ·
  `crypto-fixture` 6 · `sandbox-browser` 6 · `retire-archive` 3 ·
  `tls-protocol-fixture` 3 · `trivy-config` 3 · `trivy-sbom` 3 ·
  **total 74** across **8 packages** — exact match with docs.
- Scheduler: `portfolio-morning-resume` (`0 9 * * *` Asia/Tokyo, PUT
  scaling AUTOMATIC) and `portfolio-midnight-stop` (`0 0 * * *`, PUT
  MANUAL count 0), both **PAUSED**, both still targeting
  `…/services/portfolio` (deleted) via
  `portfolio-scheduler@aigent-ace-1787626221131.iam.gserviceaccount.com`.
- Budgets: as table in §2 (spend cap `CONFIGURED`; alert active).

## 4. Deletion approval procedure (nothing deleted yet)

Gate (h) in `APPROVALS-PENDING.md`（未追跡の参照先: `securi-oss-audit-v2/APPROVALS-PENDING.md`） §8 and
`DEPLOY-GATES.md`（未追跡の参照先: `securi-oss-audit-v2/DEPLOY-GATES.md`） §(h). A general "clean up
leftovers" reply is **not** sufficient — the registry deletion must be
named explicitly. Required reply shape:

```text
Approve (h): delete Artifact Registry portfolio repo (8 packages/74 versions, ~664 MB) = 〈yes|no, keep as archive〉; paused scheduler jobs = 〈delete|keep paused〉; budget/spend-cap settings = 〈delete|keep〉. Actual-charge check = 〈parent to attempt via billing export you identify|skip〉.
```

After that named approval only, the parent will:

1. Re-run §3 inventory read-only; record package/version/digest/size
   list; re-confirm no Cloud Run service/job references the repo;
   confirm VPS canonical URL still anonymous-401.
2. Delete **only** the named items. Illustrative commands (confirm
   project/location from step 1 first; not run by this check):
   `gcloud artifacts repositories delete portfolio --project=<PROJECT> --location=<REGION>`,
   `gcloud scheduler jobs delete <job> --project=<PROJECT> --location=<REGION>`,
   `gcloud billing budgets delete <budget-id> --billing-account=<ACCOUNT>`
   (each budget judged separately).
3. Verify absence via API reads; re-confirm
   `https://securi.aigent-works.com/` anonymous 401; report what was
   deleted. No Sakura VPS resource is touched.

Risks / irreversibility (from gate (h)): registry deletion destroys the
last copies of 74 deployed images incl. rollback candidates; any
undiscovered reference breaks on next run (mitigated: services gone,
Jobs = 0, but paused-job run state beyond PAUSED is UNKNOWN and
cross-project references were never inventoried). Keeping risks
continued storage billing (amount UNKNOWN). Deleting budgets removes
spend guardrails. **Registry deletion is irreversible** — keeping is
reversible, deleting is not.

Unknowns that remain regardless: actual billed amount to date and
whether storage billing is ongoing (no standard billing export in the
readable BigQuery dataset; other-project export UNKNOWN); retention/
legal need for the 74 historical images.

## 5. Blocker statement

No blocker for read-only inventory: `gcloud` 586.0.0 is installed at
`/opt/homebrew/bin/gcloud` and authenticated as `u24to45y@gmail.com`.
The only prerequisite defect is the default-project drift
(`aigent-ace` vs `aigent-ace-1787626221131`) — worked around by pinning
`--project` on every command (§3). Deletion remains blocked on the
explicit gate-(h) approval in §4; no deletion was executed.
