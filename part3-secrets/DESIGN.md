# Secrets target design

```mermaid
flowchart TD
  Dev[Developer PR] --> GH[GitHub Actions: tests, scans]
  GH -->|protected main, OIDC| ECR[ECR image push]
  GH -->|version bump PR| Repo[GitOps repository]
  Repo --> Argo[Argo CD: orders AppProject + RBAC]
  Argo --> K8s[EKS orders namespace]
  ESO[External Secrets Operator] -->|IRSA, scoped GetSecretValue| SM[AWS Secrets Manager]
  SM --> KMS[AWS KMS customer-managed key]
  ESO --> K8s
  K8s --> Pod[orders-api pods: dedicated ServiceAccount]
  Pod --> RDS[(RDS PostgreSQL)]
  Staff[Google Workspace SSO + MFA] --> GH
```

- **Storage:** Secrets Manager, one secret per service/environment, KMS customer-managed key, rotation and CloudTrail audit. Never store values in Git, Helm values, Terraform outputs or chat.
- **Delivery:** ESO `ExternalSecret` creates a namespace-local Kubernetes Secret. ESO's IRSA role can read only `prod/orders-api/db`; application service account has no AWS secret permissions. Kubernetes RBAC restricts Secret reads to ESO and the workload namespace; enable EKS envelope encryption and etcd encryption.
- **CI:** GitHub OIDC trust is constrained to exact repository, protected `main` branch and a GitHub Environment subject. PR checks have read-only repo permission and no `id-token: write`. The deploy role pushes only to the orders-api ECR repository and updates a GitOps PR; it does not read Secrets Manager or run `kubectl` in production.
- **Why this choice:** Secrets Manager + ESO is managed, auditable and low-operations for three platform engineers and 25 services. SOPS is a reasonable alternative but puts more key/decryption workflow responsibility into CI and developer tooling. Vault would add operational overhead at this team size.

## Trust boundaries

GitHub (untrusted PR code) is separated from protected branch deployment; AWS STS issues short-lived credentials only to exact GitHub identity. EKS namespaces and service accounts are separate workload identities. Secrets Manager/KMS is a separate data boundary; application pods receive only their own secret. Production sync and rollback require the orders production role.
