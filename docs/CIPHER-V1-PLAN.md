# CIPHER v1 Build Plan

## Context

CIPHER answers one question for a security team: **"This newly exploited vulnerability just dropped. Does it affect us, how, and who fixes it?"**

Today that question takes a human hours or days. They check whether the affected package is in any repo, whether that repo is actually deployed, whether the deployed thing is reachable from the internet, what the workload's IAM role can touch, and who owns it. Existing scanners answer fragments of this and hand over a ranked list. The list is not the answer.

The market position is narrower than "we build a security graph." Wiz sells a code-to-cloud security graph with attack path analysis, CrowdStrike does graph-based exposure, XM Cyber does attack path validation, and [Cartography](https://github.com/cartography-cncf/cartography) pulls AWS plus GitHub into Neo4j for free. The graph is not the moat. The moat is the **evidence and uncertainty layer**: every hop in the chain carries what was checked, what it proved, and what could not be determined, and the system says "insufficient evidence" out loud rather than letting a failed search read as safety. Combined with reachability filtering against KEV and EPSS, this is where the false-positive collapse actually comes from and where trust is earned.

Decisions already made:
- **Live integrations from day one.** Real GitHub App, real AWS read-only role, real public threat feeds. Fixtures exist only as recorded API responses in the test suite.
- **One deployment chain.** GitHub repo → Actions build → container image → ECS Fargate or Lambda → IAM role → data store, plus public ingress via ALB or API Gateway. Node and Python dependency ecosystems. Everything outside this returns an explicit `unsupported` verdict, never silence.
- **TypeScript everywhere** for v1, with a process boundary reserved for a future Python analyzer.
- **Output is the web app plus a GitHub issue**, with post-fix verification closing the loop.

This repo (`jabezcloud/Deploy`) is a scratch pad. The plan targets a fresh CIPHER repository.

---

## Non-negotiable product rules

These are product requirements, not nice-to-haves. Enforce them in types so they cannot be skipped.

1. **Three verdicts, never two.** `EXPOSED`, `NOT_EXPOSED`, `INSUFFICIENT_EVIDENCE`. A traversal that fails to find a path because data was missing returns the third, never the second. Make this structurally impossible to get wrong: the traversal returns `Result<Path[], MissingEvidence[]>`, and `NOT_EXPOSED` is only constructible when the missing-evidence list is empty.
2. **Every hop cites its source.** Each edge in a returned path carries `{ source: 'github'|'aws'|'feed', apiCall: string, observedAt: ISO8601, raw: JSONPointer }`. If a hop cannot cite, it is not a hop, it is an assumption, and assumptions render visually distinct in the UI.
3. **Staleness is a first-class signal.** Every fact has `observedAt`. Any fact older than the tenant's sync interval downgrades a verdict toward `INSUFFICIENT_EVIDENCE`. A confident answer from three-day-old inventory is a lie.
4. **Read-only by default.** The AWS role is read-only. The GitHub App's only write scope is issue creation. No remediation is ever executed automatically in v1.
5. **Record every outcome.** Prediction, confirmation, recommendation, whether it was accepted, and whether the re-check showed the exposure gone. This table is the compounding asset; it is worthless if backfilled later.

---

## Architecture

```
apps/
  web/            Next.js App Router. Investigation UI + marketing site.
  api/            Node service. REST + webhooks + job endpoints.
  worker/         Job runner: syncs, investigations, verification re-checks.
packages/
  engine/         Pure correlation + traversal + evidence. Zero I/O. The asset.
  connectors/     GitHub, AWS, feeds. Each behind a narrow interface.
  db/             Schema, migrations, typed query layer.
  shared/         Types, verdict primitives, errors.
  cli/            `cipher investigate CVE-XXXX-YYYY --tenant X`
```

**Why a monorepo with `engine` isolated and I/O-free:** the engine is the part you will test hardest, rewrite least, and eventually license or move. Keeping it pure means every investigation is reproducible from a stored snapshot, which is what makes the outcome-learning loop trustworthy and what lets you re-run a past investigation against improved logic to measure whether you got better.

**Storage: Postgres, not Neo4j.** Tempting to reach for a graph database because the product is a graph. Do not, yet. At v1 scale a tenant has thousands of nodes, not millions, and the traversals are bounded at six hops. Postgres recursive CTEs handle this comfortably, and you get transactions, migrations, row-level security for tenant isolation, and one fewer operational system. Supabase is a reasonable host and is available in this environment. Revisit only when a real tenant's traversal misses its latency budget, and let that measurement make the decision.

**The reserved Python boundary:** the engine calls analyzers through an `Analyzer` interface returning `Promise<Evidence[]>`. The v1 reachability analyzer is TypeScript. When call-graph reachability needs real static analysis, a Python worker implements the same interface over a job queue. No engine change.

---

## Data layers

### 1. Threat feed (no customer credentials, build first)

- **CISA KEV** — confirmed exploitation. The trigger for an investigation. Poll hourly.
- **EPSS** — daily exploitation probability. FIRST's guidance of EPSS > 0.02 captures roughly half of exploited CVEs while cutting workload by about 92 percent. Use as a priority signal, never as a gate on a KEV entry.
- **OSV / GitHub Advisory** — maps a CVE to concrete package name and affected version ranges. This is the layer that actually makes a CVE actionable; NVD's CPE strings alone will not cleanly match a `package-lock.json`.
- **NVD** — CVSS, descriptions, references.

Store feeds tenant-independently, in a shared schema. It is the same public data for everyone and re-fetching per tenant is waste.

### 2. Code inventory (GitHub App)

Permissions, requested minimally: `contents: read`, `metadata: read`, `actions: read`, `packages: read`, `issues: write`, `administration: read` for CODEOWNERS. Nothing else. Every additional scope is a security review you have to pass at a customer.

Extract per repo: dependency manifests and lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `requirements.txt`, `poetry.lock`, `Pipfile.lock`), Dockerfiles, GitHub Actions workflows, CODEOWNERS, default branch, last push.

**The hard part, name it now:** linking a repo to a running workload. Do it in priority order, and record which method succeeded on each link, because the confidence of the whole chain depends on it.
1. **Image digest match** (strong). The Actions run pushed `sha256:abc...` to ECR; the ECS task definition references that same digest. This is provable and is the only link that should carry full confidence.
2. **Image tag match** (medium). Same repository and tag, no digest. Tags move, so this is downgraded evidence.
3. **OIDC deployment trace** (strong). The workflow assumed a specific AWS role via OIDC and called `UpdateService`. Visible in CloudTrail if the tenant grants that read.
4. **Resource tagging** (weak). A `git-repo` tag on the resource. Customer-maintained, therefore often wrong. Explicitly labeled low confidence in the UI.
5. **Name heuristic** (never sufficient alone). Repo name resembles service name. This may raise a candidate for a human to confirm; it may never on its own produce an `EXPOSED` verdict.

### 3. Cloud inventory (AWS, cross-account role)

Customer creates a role with `SecurityAudit` plus a small explicit addition, trusting your account with an `ExternalId`. Never ask for keys. Ship the CloudFormation and Terraform templates on day one; this is the single biggest point of friction in the whole onboarding, and a copy-paste template is the difference between a pilot starting today and starting in three weeks.

Read: ECS (clusters, services, task definitions), Lambda (functions, config, layers), ECR (repositories, image digests, scan findings), IAM (roles, attached and inline policies, trust relationships), EC2 (security groups, VPCs, subnets, route tables), ELBv2 (load balancers, listeners, target groups, scheme), API Gateway, RDS and S3 as target assets, and optionally CloudTrail for deployment tracing.

Rate limits will bite. Use pagination, exponential backoff, and a per-tenant token bucket. A full sync of a mid-size account is minutes, not seconds; design the UI to show sync progress rather than pretending it is instant.

### 4. Derived graph

Typed nodes: `Repo`, `Workflow`, `Image`, `Workload`, `Role`, `Policy`, `SecurityGroup`, `LoadBalancer`, `DataStore`, `Package`, `Vulnerability`.

Typed edges, each with `confidence` and `evidence`: `BUILDS`, `PUBLISHES`, `RUNS_IMAGE`, `ASSUMES_ROLE`, `GRANTS`, `EXPOSED_VIA`, `CAN_ACCESS`, `DEPENDS_ON`, `AFFECTED_BY`, `OWNED_BY`.

---

## The investigation, step by step

Input: a CVE ID and a tenant. Output: a verdict with a cited evidence chain.

1. **Resolve the CVE to packages.** Via OSV and GitHub Advisory. If no package mapping exists, stop at `INSUFFICIENT_EVIDENCE` with reason `unmapped_cve`. Do not guess from the description text.
2. **Match against lockfiles.** Resolved versions from lockfiles, not manifest ranges. Range matching against a manifest is how you generate the false positives you are supposedly fixing. Record the exact resolved version and the lockfile path.
3. **Trace repo to deployment.** Apply the link methods above in order. Carry the confidence of the weakest link forward; a chain is never stronger than its weakest hop.
4. **Determine ingress.** Is the workload behind an internet-facing ALB or a public API Gateway? Check the load balancer scheme, the security group ingress rules, the subnet route tables for an internet gateway, and the listener rules. A public ALB in front of a service that does not route to it is not exposure.
5. **Determine blast radius.** Resolve the task or function execution role, expand attached and inline policies, resolve wildcards, and identify which concrete data stores it can reach and with what actions.
6. **Apply reachability.** v1 is conservative and honest: does the vulnerable package appear in the runtime dependency tree rather than only in dev dependencies, and is the vulnerable component plausibly on a request path? Where this cannot be determined, say so. Do not claim call-graph reachability you have not implemented.
7. **Assemble the verdict.**
   - `EXPOSED` requires: confirmed vulnerable version deployed, a cited path from ingress to the workload, and at least one reachable sensitive target. Every hop cited, zero missing evidence.
   - `NOT_EXPOSED` requires zero missing evidence and a specific stated reason: not deployed, not internet-reachable, dev-dependency only, or version not in the affected range.
   - `INSUFFICIENT_EVIDENCE` otherwise, listing precisely what is missing and the exact permission or data needed to resolve it. This is the screen that earns trust, so design it as carefully as the success case.
8. **Assign an owner.** CODEOWNERS on the repo first, resource tags second, last committer third. Never leave it unassigned.
9. **Write the GitHub issue.** Title, verdict, the evidence chain with source citations, the specific remediation (upgrade to version X), and the explicit unknowns. Include a `cipher-investigation-id` marker for later correlation.
10. **Verify after the fix.** On issue close, or on a push to the default branch touching the lockfile, re-run the identical investigation and record whether the exposure is gone. Comment the result on the issue. Store the outcome.

---

## Milestones

Each milestone ends with something demonstrable. Do not start the next one until the current one runs against a real account.

**M1 — Feeds and skeleton.** Monorepo, Postgres schema, migrations. KEV, EPSS, OSV, NVD ingestion running on a schedule. CLI: `cipher feed sync` and `cipher cve CVE-2026-XXXXX` prints package mappings. *Demo: real KEV entries resolving to real package ranges.*

**M2 — GitHub ingestion.** GitHub App, installation flow, repo and lockfile extraction, dependency parsing for Node and Python, CODEOWNERS. CLI: `cipher scan-repos --cve X` lists affected repos with exact resolved versions. *Demo: pointed at a real org, correctly finds which repos carry the vulnerable version.*

**M3 — AWS ingestion.** Cross-account role, CloudFormation and Terraform templates, inventory sync for the resource set above. CLI: `cipher sync-aws` and `cipher inventory`. *Demo: a real AWS account's workloads, roles, and ingress enumerated.*

**M4 — The engine.** Correlation with all five link methods, graph construction, traversal, evidence rules, the three-verdict type. This is where the differentiation lives, so budget the most time here. CLI: `cipher investigate CVE-X` prints a full cited chain. *Demo: end to end, real CVE, real org, real account, one command.*

**M5 — Web app.** Investigation view with the visual evidence chain, the unknowns panel treated as a first-class screen, inventory browser, tenant auth and onboarding.

**M6 — The loop.** GitHub issue creation, ownership assignment, close-triggered re-verification, the outcomes table, and a simple accuracy dashboard: how many verdicts, how many confirmed correct by a human, how many fixes verified.

**M7 — Marketing site.** The cinematic reveal, on the same deploy, with a skip-to-product link above the fold and a real investigation screenshot rather than an illustration.

---

## Validation, which matters more than the roadmap

Before M7, run the test the screenshots describe. Three to five teams, real CVEs, real environments.

Measure four things and write them down as numbers:
1. **Time to answer.** Their current manual process versus CIPHER, in minutes.
2. **Accuracy.** Of your `EXPOSED` verdicts, how many did an engineer confirm? Of your `NOT_EXPOSED`, how many were wrong? Track the second one ruthlessly. A false `NOT_EXPOSED` is the failure that ends the company.
3. **Onboarding time.** From "yes" to first investigation. Target under one hour. If it is a week, the product does not matter yet.
4. **Willingness to pay** alongside the scanner they already own.

If accuracy is below roughly 90 percent on `EXPOSED` and near 100 percent on `NOT_EXPOSED`, do not add coverage. Fix accuracy. Coverage on top of a wrong answer just produces more wrong answers faster.

---

## Verification

**Per package:**
- `packages/engine` — unit tests over recorded fixtures. Golden-file tests per scenario: the digest-match path, the tag-only downgrade, the dev-dependency-only case, the missing-CloudTrail case producing `INSUFFICIENT_EVIDENCE`. Property test: no traversal with a non-empty missing-evidence list can ever produce `NOT_EXPOSED`.
- `packages/connectors` — recorded HTTP fixtures via nock or msw. One live smoke test per connector, gated behind an env var, run against a real sandbox account before each release.
- `packages/db` — migration up and down on a throwaway Postgres in CI.

**End to end, the real check:**
1. Stand up a deliberately vulnerable sandbox: a repo pinning a known-vulnerable package, an Actions workflow building and pushing to ECR, an ECS Fargate service behind an internet-facing ALB, a task role with S3 read on a bucket holding fake sensitive data.
2. `cipher investigate <that CVE> --tenant sandbox` → expect `EXPOSED` with a fully cited six-hop chain.
3. Confirm a GitHub issue was created and assigned via CODEOWNERS.
4. Bump the package, merge, redeploy, re-run → expect `NOT_EXPOSED` with reason `version_not_affected`, and the issue commented and closed.
5. Negative controls, all four required: a vulnerable package in a repo that is not deployed → `NOT_EXPOSED / not_deployed`. A vulnerable package in a private-subnet service → `NOT_EXPOSED / not_internet_reachable`. A vulnerable dev dependency → `NOT_EXPOSED / dev_dependency_only`. AWS role revoked mid-run → `INSUFFICIENT_EVIDENCE` naming the missing permission, and crucially not `NOT_EXPOSED`.
6. Chaos check: throttle the AWS API and confirm verdicts degrade to `INSUFFICIENT_EVIDENCE` rather than silently returning partial graphs.

**Manual review gate before any pilot:** an engineer reads ten investigations end to end and checks every citation resolves to a real API response. If a citation cannot be traced, that is a release blocker.

---

## Risks

- **Repo-to-workload linking is the whole product.** If digest matching fails in a customer's setup, everything downstream degrades to guesswork. Budget real time here and instrument which link method succeeds per customer.
- **AWS onboarding friction.** Getting a security team to deploy a cross-account role is a procurement event. The templates, a least-privilege policy document, and a clear explanation of exactly what you read are sales collateral as much as code.
- **A single false `NOT_EXPOSED` is fatal to trust.** Bias every ambiguity toward `INSUFFICIENT_EVIDENCE`. It is the less impressive demo and the more survivable product.
- **Incumbent overlap is real.** Wiz and CrowdStrike ship attack path analysis today. The wedge is depth of evidence and honesty about uncertainty on one chain, not breadth.

---

## Sources

- [Wiz Security Graph](https://www.wiz.io/lp/wiz-security-graph) and [What is Attack Path Analysis](https://www.wiz.io/academy/detection-and-response/attack-path-analysis)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog/reducing-significant-risk-known-exploited-vulnerabilities)
- [Reducing CVE False Positives Using Reachability and Exploitability](https://www.opsmx.com/blog/reducing-cve-false-positives-using-reachability-and-exploitability/)
- [Cartography](https://github.com/cartography-cncf/cartography)
- [Attack Surface Management with a Graph, CloudQuery](https://www.cloudquery.io/blog/attack-surface-management-with-graph)
