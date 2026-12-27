# learnapp Security Engineer take-home

This repository contains the implementation and evidence-backed write-up for the five assignment parts. All names, account IDs, keys, IPs and hostnames are fictional as supplied.

## Where to look first

- `part1-cloudflare/FINDINGS.md`: request-log analysis, severity, WAF gaps and token handling. `zone.tf`, `network/`, `NETWORK.md` and `ROLLOUT.md` contain the proposed configuration and safe rollout.
- `part2-incident/INCIDENT.md` and `detection.sql`: leaked-key timeline, outage-safe migration, detection and manager update.
- `part3-secrets/`: current-state findings, target design, Terraform, ESO manifests, zero-downtime rotation, phased plan, developer guide, Argo CD/CI guardrails and AI draft review.
- `part4-vulnscan/SCAN.md` and `fixes.diff`: triage, scanner commands/limitations, release gate and the two application fixes.
- `part5-design/DESIGN.md`: platform target, ranked risks, six-month plan and ownership.

## Scope and verification

No changes were applied to a real AWS or Cloudflare account. The package's logs and reference files are not copied into this submission. The WordPress log evidence is treated as a confirmed compromise; the AWS CloudTrail export confirms reads of user-export objects. The quote-service diff fixes SQL injection and unsafe YAML parsing. Runtime pytest and Terraform/provider validation could not be completed in this workspace because Flask/Terraform and dedicated security scanners were unavailable; those checks are wired into the repository workflow or listed as pre-release requirements.

## What was cut

