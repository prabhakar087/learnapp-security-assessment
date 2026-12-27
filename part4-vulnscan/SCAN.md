# Quote-service security scan and triage

**Release recommendation: block production.** The SQL injection, unsafe YAML loader, exposed historical credential, public S3 objects, internet-wide Postgres ingress and wildcard CI role are release blockers. The two code fixes in `fixes.diff` address SQL injection and unsafe YAML construction/parsing. Infrastructure and credential issues require separate changes/rotation and are not fixed by the code diff.

## Commands and tool versions

Run from the cloned `quote-service` repository. Versions recorded in this workspace: Git `2.47.3`; Python `3.13.5`. `gitleaks`, `trivy`, `semgrep`, `bandit`, `checkov`, `pip-audit` and Terraform were not installed in the execution environment, so no results from those tools are claimed. The following lightweight checks were actually run; use the recommended scanners in CI before release.

```bash
# 1) Secret-in-history scan (Git history, not just current tree)
git --version
git log --all --format='%H %s' -- config.py
git log --all -p -- config.py | grep -nE 'AKIA[0-9A-Z]{16}|aws_secret_access_key|AWS_SECRET_ACCESS_KEY'
# Finding: historical config.py commit contained an AWS access key ID and secret.

# 2) SAST / source-pattern review (Python 3.13.5)
python --version
git show main:app.py | grep -nE 'execute\(.*%|yaml\.load|FullLoader|subprocess\.'
python -m compileall -q app.py config.py
# Findings: interpolated SQL at app.py:79 and FullLoader at app.py:87 before fix.

# 3) IaC policy scan (manual static checks; no Terraform executable available)
grep -nE 'Principal.*\*|Action.*\*|0\.0\.0\.0/0|http_tokens|PublicRead|repo:learnapp/\*' infra/main.tf
# Findings: public S3 GetObject, public Postgres ingress, IMDSv1 optional, wildcard GitHub OIDC subject and Action=*.

# 4) Dependency inventory (not a vulnerability database scan)
cat requirements.txt requirements-dev.txt
python -m pip_audit -r requirements.txt  # attempted; module not installed in this workspace
```

`compileall` verifies syntax only; it is not evidence that runtime tests pass. Flask is not installed in this workspace, so pytest could not be executed here. The added tests should be run in CI after installing the pinned requirements. `terraform validate`, Checkov/Trivy/Semgrep and a full secret scanner remain required before release.

## Triage

| Finding | Where | Tool(s) | True/false positive | Severity in this context | Reason |
|---|---|---|---|---|---|
| SQL injection in author search | `app.py:79-80` | SAST pattern review; manual code review | True positive | **Critical** | User input is interpolated into SQL; tautology/UNION payloads can read data. Fixed with a bound parameter. |
| Unsafe YAML object construction | `app.py:87`; PyYAML 5.3.1 | SAST pattern review; dependency inventory | True positive | **High** | `yaml.load(..., FullLoader)` on attacker-controlled import data is unsafe on this old PyYAML line; move to `safe_load`, catch parser errors and update PyYAML. |
| Historical AWS credential in Git history | prior `config.py` commit (removed in `e4bba21`) | Git history secret-pattern scan | True positive as a credential-shaped secret; fictional/test value per assignment | **High** if ever live | Removing it from the current file does not remove it from Git history. Revoke if real, rotate and rewrite/retain history per incident policy; this exercise value is explicitly fictional. |
| Public S3 export objects | `infra/main.tf:32-43` | IaC static scan | True positive | **Critical** | `Principal="*"` permits anonymous reads of exported data. Block public access, remove policy, scope access to consumer roles and investigate prior access. |
| Postgres ingress from internet | `infra/main.tf:53-59` | IaC static scan | True positive | **Critical** | `0.0.0.0/0:5432` exposes the database to internet scanning/brute force. Restrict source to application SG. |
| GitHub OIDC trust wildcard | `infra/main.tf:107-111` | IaC static scan | True positive | **High** | `repo:learnapp/*` lets other repos/refs in the org assume role; bind exact repo and protected branch/environment. |
| CI uses `pull_request_target` with AWS OIDC | `.github/workflows/ci.yml:3-20` | Workflow review | True positive | **Critical** | Privileged workflow checks out PR head then obtains AWS credentials. Untrusted PR code can execute with cloud role. Replace with `pull_request` read-only and protected push deployment. |
| CI role `Action="*"` | `infra/main.tf:123-129` | IaC static scan | True positive | **Critical** | Compromised CI role can act across account resources. Restrict to required ECR push actions and one repository. |
| IMDSv1 permitted | `infra/main.tf:75-78` | IaC static scan | True positive | **High** | `http_tokens="optional"` allows IMDSv1; require IMDSv2 and attach a least-privilege instance profile. |
| Python 3.8 base image | `Dockerfile:1` | Dockerfile review | True positive | **High** | Runtime is end-of-life and receives no security fixes. Move to supported Python 3.12 slim and pin image digest in release pipeline. |
| `.env` copied into image | `Dockerfile:7` | Dockerfile review | True positive | **High** | Build context can bake local credentials into layers. Remove COPY, add `.env` to `.dockerignore`, use runtime secrets. |
| Paramiko 2.4.0 / requests 2.19.1 / PyYAML 5.3.1 | requirements files | Dependency inventory; pip-audit unavailable | True positive outdated dependencies; exact CVE status not verified here | **High/Medium** | Upgrade to supported patched releases and run pip-audit/Trivy against lockfile before release; do not claim a specific CVE without scanner evidence. |
| MD5 response cache key | `app.py:48-50` | Manual review | False positive for secret hashing | **Low** | It is a non-security cache key over fixed values, not password/signature storage. Replace only if collision resistance becomes relevant. |
| Test fixture credentials | `tests/fixtures/fake_credentials.json` | Secret-pattern scan | False positive as a live secret | **Low** | Fixture is explicitly labelled fake and is used only to test shape. Allowlist this single fingerprint/path with rationale; never allowlist the directory or disable scanning. |

## Fix selection

I fixed the two most serious application-code issues: SQL injection and unsafe YAML parsing. The first can expose or alter quote data through a public search endpoint; the second accepts attacker-controlled YAML and uses an unsafe loader on an outdated dependency. Both have focused regression tests. The exposed credential, public bucket, database SG and CI/IAM weaknesses are more serious platform risks, but cannot be made safe by changing only the Flask application; they require key revocation, Terraform policy/network changes and a workflow trust redesign.

Validation performed: `git diff --check` and `python -m compileall -q app.py config.py`; the diff is in `fixes.diff`. Runtime pytest was not run because Flask is absent from this workspace. Run `pip install -r requirements-dev.txt && pytest` in CI.

## Release note to developers (5 lines)

**Do not release** until SQL injection and unsafe YAML parsing are fixed and regression tests pass. Also block release until the public S3 policy and internet-wide database ingress are removed, the CI `pull_request_target` credential path is replaced, and any real historical credentials are rotated. The Docker base image and vulnerable/outdated dependency set must be upgraded before production. MD5 cache-key cleanup can wait until **23 Dec 2026**. False-positive suppression and scanner baseline review can wait until **30 Dec 2026**, with security approval.

## CI gate

- **Every PR:** gitleaks (fail on verified secret; allowlist one fixture fingerprint only), Semgrep/Bandit (fail on high-confidence SQL injection, unsafe deserialization, command injection; suppress with inline rule ID + justification + security review), pip-audit (fail on known Critical/High; Medium requires owner/expiry), Checkov/tfsec (fail on public data stores, world-open database/admin ports, wildcard IAM, unpinned/unsafe metadata settings), YAML/Kubernetes schema validation and unit tests.
- **Image build:** Trivy filesystem/image scan; fail on Critical and High fix-available findings. Produce SBOM and retain it with the image digest.
- **Scheduled weekly:** full history secret scan, full dependency/image scan including unfixed CVEs, IaC scan, base-image freshness and ECR image re-scan. Alert owners on new findings.
- **False positives:** developer adds a narrow tool-native suppression with rule ID, file/line or fingerprint, reason, owner and expiry date. A security owner reviews it; no blanket directory, rule-set or scanner disable. Recheck suppressions monthly.
