# AI-generated design — pull request review

**Decision: request changes; do not merge as written.** It is not least privilege and its rotation claim is unsafe for this application's connection-pool behaviour.

| File / location | Blocker and impact | Required fix |
|---|---|---|
| `ai-draft/terraform/main.tf` IRSA trust (role `orders_api`) | Trust checks `aud` but not `sub`; any service account in the cluster using the cluster OIDC provider may assume the role. | Add exact `system:serviceaccount:orders:orders-api` (or the ESO SA if ESO fetches the secret) subject. The actual workload identity should be ESO, not app pods, when ESO materialises the K8s Secret. |
| `ai-draft/terraform/main.tf` `orders_api_read` policy | Resource `secret:prod/*` permits reading all production secrets; not service-scoped. | Restrict to the exact orders DB secret ARN including generated suffix; scope KMS decrypt to the key and Secrets Manager via-service/encryption context. |
| `ai-draft/terraform/main.tf` GitHub OIDC trust | `sub = repo:learnapp/platform-gitops:*` allows any ref/environment in the repo to assume deploy role, including untrusted branches/PRs. | Require protected `main` plus a protected GitHub Environment subject; PR workflows get no OIDC token. |
| `ai-draft/terraform/main.tf` ECR permissions | `ecr:GetAuthorizationToken` on `*` is required by AWS; other ECR actions should be limited to the one repository. This is mostly fine if scoped as shown. | Keep token action `*`; scope image actions to orders-api repository. |
| `ai-draft/k8s/external-secrets.yaml` | ClusterSecretStore references `external-secrets` SA but no IRSA annotation/service account is created in this draft. | Create the namespaced SA and annotate it with the ESO reader role ARN; ensure the role trust sub matches it. |
| `ai-draft/k8s/external-secrets.yaml` | `ClusterSecretStore` is cluster-wide; any namespace with RBAC to create ExternalSecrets may request the orders secret unless ESO controller/namespace policy prevents it. | Prefer namespace-scoped SecretStore for orders or enforce admission/RBAC so only orders namespace can reference this store. |
| `ai-draft/ROTATION.md` steps 2–4 | One password value is rotated and ESO refreshes every hour; app env vars are read once at process start. Reloader restart does not make a single-user password flip safe; long-lived old pools/new connections can fail. | Use alternating DB users, keep old principal valid through rollout, use a shorter refresh, readiness-gated rolling restart and verify old sessions drained before retiring it. |
| `ai-draft/terraform/main.tf` OIDC provider thumbprint | Hard-coded thumbprint may age/rotate and provider creation may conflict if GitHub provider already exists in account. | Import/reuse one account-level provider; validate current certificate chain and document ownership/rotation. |
| `ai-draft/terraform/main.tf` KMS policy | Account-root admin statement is a standard IAM delegation pattern, not automatically a vulnerability; however it gives account administrators key administration authority. | Accept only with documented break-glass/admin controls and separate key administration from secret-reader roles. |

## Looks suspicious but acceptable

- `ecr:GetAuthorizationToken` with `Resource: "*"` is required by ECR; the upload/push actions remain repository-scoped.
- A KMS key policy naming the account root principal is a common way to enable IAM policy delegation. It must be paired with tightly scoped IAM policies and key-admin governance.
- The AWS provider's `~> 5.0` constraint is consistent with the starter's provider line; exact lockfile pinning should be added in the real repository.

## AI process change

Require a human reviewer to verify trust-policy `sub` conditions, resource ARNs, and application rotation semantics against the actual runtime before any AI-generated security Terraform or runbook can be approved; attach test evidence to the PR.
