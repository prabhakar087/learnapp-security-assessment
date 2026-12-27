# Rollout plan

| Phase | Work / owner | Measure and evidence | Rollback |
|---|---|---|---|
| Week 1 | **me:** inventory orders-api secrets, remove chat/shared-note flow, create KMS/Secrets Manager secret and IRSA role. **platform:** review IAM and ESO installation. | Secret inventory/owner/rotation date; Terraform plan; IAM Access Analyzer review; CloudTrail read events. | Keep existing Secret until ESO target is synced; do not cut application over. |
| Week 2 | **me:** deploy ESO ExternalSecret and dedicated service account in staging; test alternating-user rotation and Reloader rollout. | ESO Ready condition, rotation Lambda logs, synthetic DB transactions, old/new principal connection counts. | Restore prior secret version and old Deployment; retain both DB users. |
| Week 3 | **me:** production canary (one replica/controlled rollout), then all orders-api replicas. | Readiness, p95 latency, 5xx/auth failures, connection pool saturation, secret refresh age. | Pause rollout, restore previous secret version, roll back Deployment; no password disable until stable. |
| Weeks 4–6 | **me + platform review:** migrate 4–5 services per wave; remove old K8s Secrets and rotate exposed values. | Per-service owner, secret source, last rotation, ESO health, CloudTrail evidence. | Roll back one service at a time; never big-bang rotate. |
| Weeks 7–10 | **platform:** migrate remaining services; **me:** enforce policy and dashboards. | 100% inventory coverage, no static CI keys, rotation compliance, RBAC tests. | Exceptions time-bound with owner and compensating control. |

Do not migrate `payments` until the PSP confirms the exposed key has been revoked and a new value is stored in its own secret. Existing secrets are migrated service-by-service: create destination secret, validate sync, deploy workload, confirm usage, then delete the old Secret and revoke the old value. No values are copied into Terraform state or Git.
