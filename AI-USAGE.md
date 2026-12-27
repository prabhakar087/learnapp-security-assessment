# AI usage disclosure

AI assistance was used to structure the review, draft documentation, generate Terraform/Kubernetes/GitHub Actions examples, and help analyse the supplied request and CloudTrail logs. No live infrastructure was accessed or changed.

Examples of checks/corrections made during review:

- A generic recommendation to restart pods after updating a Kubernetes Secret is insufficient here: the application reads environment variables once and maintains long-lived database pools. The design was changed to Secrets Manager alternating-user rotation, ESO refresh, readiness-gated rolling restart and a drain/verification period while the old DB principal remains valid.
- A broad API WAF bypass and generic `okhttp/` block would both be unsafe: the bypass permits injection probes to skip managed rules, while the UA block blocks the documented Android media downloader. The proposed rules remove both broad behaviours and retain application-side controls.
- The supplied AI draft claimed zero-downtime rotation using one DB password and a pod restart. That claim is rejected in `part3-secrets/AI-REVIEW.md` because it ignores process-start environment semantics and connection pools.

All AI-generated code must be run through formatter, provider validation, schema validation, scanner gates and human review. The environment did not contain Terraform, Flask, gitleaks, Trivy, Semgrep, Checkov, Bandit or pip-audit; no successful run of those tools is claimed.
