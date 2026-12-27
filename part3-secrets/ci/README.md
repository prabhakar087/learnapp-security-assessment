1. Developer opens a PR; unprivileged CI runs tests, secret scanning and manifest/policy checks with no AWS credentials.
2. Review and branch protection approve the change; merge to protected `main` starts the publish job in the protected `production` environment.
3. GitHub OIDC exchanges the exact repository/environment identity for short-lived ECR push permissions; the image is built, scanned and pushed with an immutable SHA tag.
4. A GitOps PR updates the image digest; Argo CD AppProject/RBAC limits orders developers to staging and production approvers to production sync/rollback.
5. Leaked secrets are blocked by secret scanning/rotation; bad images are blocked by image scanning and admission policy before promotion, while Argo CD reconciles only reviewed Git state.
