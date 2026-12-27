# Part 3 — current-state findings

| Severity | Evidence | Finding / impact |
|---|---|---|
| Critical | `platform-gitops/apps/payments/values.yaml:8-9` | A live-looking PSP key is stored in Git values. Treat as compromised: revoke/rotate with PSP, remove from history, and migrate to a secret store. |
| High | `platform-gitops/.github/workflows/deploy.yml:3-6,12-17` | Static IAM user keys are used for both PR and push workflows. PRs should never receive production credentials; long-lived key theft gives persistent access. |
| High | `platform-gitops/iam/gha-deploy-policy.json:4-6` | `ecr:*`, `secretsmanager:*` on `*` is far broader than image push and permits secret theft/mutation. |
| High | `platform-gitops/apps/orders-api/deployment.yaml:14` | Uses default service account; no workload identity. Any pod compromise can inherit node credentials if IMDS is reachable. |
| High | `platform-gitops/apps/orders-api/deployment.yaml:23-27` plus context | Password is a static Kubernetes Secret, read only at process start; no rotation schedule or reload. A secret update alone does not update existing processes. |
| High | `platform-gitops/argocd/application-orders-api.yaml:5` | Uses Argo CD `default` project, which is not an application/team boundary. |
| Medium | `platform-gitops/docs/secrets-runbook.md:3-5` | Secret sent in chat, applied from cluster-admin laptop, copied to shared note; broad human exposure and no audit trail. |
| Medium | `platform-gitops/apps/orders-api/deployment.yaml:7,28` | 3 replicas with pool size 20 means up to 60 open connections; rotation must allow old pools to drain and new credentials to authenticate. |
| Medium | `platform-gitops/.github/workflows/deploy.yml:3-6` | `pull_request` and `push` share the same deployment job; PR code can reach credentials and deploy path. Separate unprivileged validation from protected main deployment. |
| Low | `platform-gitops/docs/secrets-runbook.md:1` | Runbook has not been maintained (last edited March 2024); no owner/inventory or expiry process. |

## Target operating model

Secrets Manager is the system of record, KMS encrypts each secret, External Secrets Operator (ESO) synchronises only named keys into the service namespace, and IRSA grants the ESO controller narrowly scoped access. Pods do not receive AWS credentials. GitHub Actions uses OIDC only on protected `main` after review; PR jobs run without AWS credentials. Argo CD owns deployment and team-specific AppProjects/RBAC scope who may sync each environment.
