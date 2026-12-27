# learnapp platform security design

## Executive view

Prioritise identity and data-path controls before buying more tools. The first six months should establish a defensible SOC 2 Type 2 evidence trail; ISO 27001 certification follows in months 6–12. Use the already-paid compliance automation platform as the evidence index, not as a substitute for operating controls. With one security owner and three part-time platform engineers, build the core controls hands-on and automate repeatable checks.

## Target architecture and trust boundaries

```mermaid
flowchart TD
  Staff[Staff: Google Workspace SSO + MFA] --> Access[SSO groups / conditional access]
  Access --> GH[GitHub protected branches + CODEOWNERS]
  Break[Emergency access: vault, MFA, dual approval, alert] --> AWS[AWS IAM Identity Center / break-glass]
  GH --> CI[GitHub Actions: PR scans, tests, SBOM]
  CI -->|OIDC short-lived role| ECR[ECR signed immutable images]
  GH -->|reviewed GitOps PR| Argo[Argo CD AppProjects + RBAC]
  Argo --> EKS[EKS private nodes / namespace isolation]
  CF[Cloudflare WAF + Access] --> ALB[Cloudflare-only origin ALB]
  ALB --> EKS
  CF --> Tunnel[Cloudflare Tunnel] --> Blog[Private WordPress]
  EKS --> ESO[External Secrets Operator + IRSA]
  ESO --> SM[Secrets Manager + KMS]
  EKS --> RDS[(Private RDS)]
  EKS --> S3[(Private S3, block public access)]
  EKS --> Logs[CloudTrail / VPC Flow / EKS audit / app logs]
  AWS --> Logs
  Logs --> Detect[Central detection + alerting / on-call]
  Logs --> Evidence[Compliance automation: immutable evidence, owners, timestamps]
  CI --> Evidence
  Argo --> Evidence
```

Trust boundaries: (1) workforce identity to SaaS control plane; (2) untrusted PR to protected deployment; (3) Cloudflare edge to AWS origins; (4) EKS namespace/workload identities; (5) application to data services/secrets; (6) production telemetry to central evidence store. Emergency access is separate from normal SSO and tested quarterly.

## Top five risks (ranked)

1. **Compromised WordPress origin and potential credential/data exposure (Critical).** The logs show successful PHP execution and environment/config output. Isolate and rebuild the host, remove public inbound access, move to Cloudflare Tunnel, rotate all reachable secrets and review persistence/data access. Add EDR/host hardening, patch SLAs and file-integrity monitoring.
2. **Public data exposure and over-permissive AWS identities (Critical).** Part 2 confirms unauthorised reads of user-export data and attacker-created access key; Part 4 has public S3 policy, world-open Postgres SG and wildcard CI role. Move workloads to instance/task roles and GitHub OIDC, remove IAM self-key management, block S3 public access, scope DB ingress to app SG, enforce IMDSv2 and alert on anomalous data events.
3. **Untrusted CI/CD can obtain production AWS credentials (Critical).** `pull_request_target` checks out PR code and assumes a wildcard role. Separate unprivileged PR validation from protected main/environment publishing, restrict OIDC `sub`, use immutable image digests, SBOM/signing and Argo CD GitOps promotion.
4. **Weak secrets lifecycle and rotation (High).** Secrets are shared in chat/notes and copied into Kubernetes manually; app env is read once, with long-lived DB pools. Standardise Secrets Manager + KMS + ESO/IRSA, inventory/owners, alternating-user RDS rotation, refresh/rollout checks and time-bound exceptions.
5. **WAF bypasses and API abuse (High).** API-wide skip bypasses managed rules, generic `okhttp` blocking harms Android users, voucher checks lack rate limiting, and origin ALB/WordPress can be reached directly. Remove broad skip, keep managed rules, add endpoint/account limits, harden origins and use Access for admin.

## Three-phase delivery plan (first six months)

| Window | Deliverables / owner | Auditor evidence | Deliberately later |
|---|---|---|---|
| Months 0–2 | **me:** incident response, credential rotation, origin lockdown, CloudTrail/data-event alerting, IAM cleanup, CI PR credential removal, secret inventory, central log retention. **platform:** review Terraform/network changes. | Incident ticket/timeline, key rotation evidence, CloudTrail queries, SG/S3 policy diffs, GitHub branch protection/OIDC config, inventory with owners, alert test records. | Full enterprise SIEM rollout; first establish reliable logs and alert ownership. |
| Months 2–4 | **me:** Secrets Manager/ESO template for orders-api; Argo AppProjects/RBAC; WAF and rate-limit rollout; ECR scan/SBOM gate; vulnerability SLAs. **platform:** review ESO, app and cluster changes. | Rotation execution logs, ESO sync status, access reviews, Argo audit events, PR scan artifacts, vulnerability tickets and remediation timestamps, WAF change/rollback evidence. | Migrate remaining services in waves; avoid big-bang changes. |
| Months 4–6 | **me + platform:** migrate remaining high-risk services, test backup/restore and incident response, access recertification, evidence automation, SOC 2 control walkthrough. **hand-off:** HR/legal own staff training and vendor/privacy records. | Completed access reviews, restore test, tabletop report, policy acknowledgements, vendor register, change approvals, control-owner attestations and continuous evidence exports. | ISO certification audit prep and broader zero-trust maturity continue months 6–12. |

## Who does the work and first 30 days

- **me (build):** incident response and rotation; Terraform IAM/S3/SG fixes; GitHub OIDC and workflow separation; secret-management reference implementation; WAF rule cleanup; alert queries/dashboards; evidence mapping.
- **platform (I build, they review):** EKS/ESO/IRSA rollout, Argo CD project/RBAC, private networking and Cloudflare Tunnel, app readiness/rotation integration. Platform engineers review production changes and own service-team migration waves.
- **hand-off:** legal/privacy owns breach notification decisions; HR owns joiner/mover/leaver and training records; Finance owns data-export business approval; compliance automation vendor connector setup is delegated because it is platform administration, not security architecture.

**First 30 days, hands-on:** contain/rebuild WordPress; revoke and replace exposed credentials; restrict S3 and DB access; replace CI static keys and unsafe PR trigger; add secret scanning; ship CloudTrail alerting; migrate orders-api to Secrets Manager/ESO in staging; publish the service secret guide and ownership inventory; implement WAF fixes and origin bypass closure plan.

## Developer friction and how to keep controls cheap

- **Secret onboarding/rotation** can slow feature work. Provide a three-step ExternalSecret template, self-service non-production secret creation, clear service ownership and automated rotation status. Developers reference a secret path without seeing production values; no ticket/chat handoff.
- **CI scanning and GitOps approvals** add PR latency. Run fast secret/SAST/unit checks in parallel on PRs, cache dependencies, publish actionable findings with line numbers, and reserve heavy image/history scans for main or scheduled runs. Use narrowly reviewed suppressions with owner/expiry, never disable the gate. Production approval is risk-based and automated for low-risk, reversible changes.

Budget: prioritise AWS-native controls (CloudTrail, IAM Access Analyzer, GuardDuty where available), Cloudflare Pro/Zero Trust, open-source scanners and the already-paid compliance platform. Reserve the ~$40k/year for the highest gaps (endpoint detection/central log retention or specialist testing) after confirming existing AWS/Google capabilities; avoid adding Vault or a large SIEM before the team can operate it.
