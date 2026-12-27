# Incident: public exposure of `svc-report-export` access key

## Conclusion and scope

The leaked key was used by an unauthorised actor. The first clear hostile source is `198.51.100.23` on 7 July 2026, using AWS CLI on a Kali host. That source successfully enumerated the identity and access keys, listed buckets and read two user-export objects. The user export contains names, email addresses, countries and subscription status: treat this as a confirmed personal-data confidentiality incident and involve the privacy/DPO and legal teams to assess notification duties. The data shown in CloudTrail proves successful `GetObject` calls, not exactly which bytes were retained or further disclosed.

A `GetCallerIdentity` event from `203.0.113.99` shortly after key creation still used the original leaked key. A second source `203.0.113.201` used the newly created key (ID redacted) and successfully read the 8 July and 9 July user exports. Treat both sources as hostile.

## UTC timeline

| UTC | Source / actor | Event and result | Assessment |
|---|---|---|---|
| 4–7 Jul, 02:00–02:07 daily | `192.0.2.200`, report-exporter Go SDK | `ListObjects` and `PutObject` to `learnapp-reports-prod` and `learnapp-user-exports` succeed. | Legitimate scheduled job: expected NAT IP, SDK/user-agent and object naming/time pattern. |
| 7 Jul 09:12 | Public GitHub commit | Long-lived key for `svc-report-export` committed publicly. | Exposure starts; alert routed to an unattended mailbox. |
| 7 Jul 09:19:44 | `198.51.100.23`, AWS CLI/Kali | `sts:GetCallerIdentity` succeeds. | Hostile use: unexpected IP and interactive CLI fingerprint. |
| 09:20:24 | Same | `iam:ListUsers` denied. | Reconnaissance; least privilege prevented it. |
| 09:20:36 / 09:20:59 | Same | `iam:GetUser` and `iam:ListAccessKeys` succeed. | Confirms identity and enumerates key material metadata. |
| 09:21:22 | Same | `s3:ListBuckets` succeeds. | Excessive `s3:ListAllMyBuckets` permission. |
| 09:21:54 / 09:22:14 | Same | `ec2:DescribeRegions` and `RunInstances` denied. Two `p3.2xlarge` attempts. | Attacker tested compute abuse; denied. |
| 09:23:34 / 09:24:06 / 09:24:14 | Same | Lists `learnapp-user-exports`; `GetObject` succeeds for 6 and 7 July user exports. | Confirmed access to personal data. |
| 09:24:44 | Same | Lists report bucket. | Reconnaissance; no report-object read shown. |
| 09:25:24 | Same | `iam:CreateAccessKey` succeeds for `svc-report-export`; new key (ID redacted) active. | Critical persistence: attacker created a second long-lived credential using self-management permission. |
| 09:25:56 / 09:26:04 / 09:26:25 | Same | Attach AdministratorAccess, CreateUser and PutBucketPolicy all denied. | Privilege escalation/persistence attempts blocked. |
| 09:35:02 | `203.0.113.99`, Boto3 | `GetCallerIdentity` succeeds. | Hostile source using the original leaked key; activity continued after the first attacker session. |
| 8 Jul 02:00–02:07 | `192.0.2.200` | Nightly job continues and writes both exports. | Production dependency still active. |
| 8 Jul 03:10:05–03:10:34 | `203.0.113.201`, Boto3 | `GetCallerIdentity`, `ListObjects`, `GetObject` for 8 July user export succeeds; CloudTrail records 48,391,450 bytes transferred out. | Confirmed further access from another hostile source using the attacker-created key. |
| 9 Jul 02:00–02:07 | `192.0.2.200` | Nightly job continues. | Revoke only after workload migration is verified. |
| 9 Jul 03:12:41 | `203.0.113.201` | `GetObject` for 9 July user export succeeds; CloudTrail records 48,455,012 bytes transferred out. | Confirmed continued unauthorised access. |
| 9 Jul 06:00 | Security team learns of alert | Detection/response begins. | Two days after initial public commit. |

## Containment and rotation — ordered, outage-safe

1. **Declare incident and preserve evidence.** Save the public commit/hash, GitHub alert, CloudTrail, S3 server access/data events, object versions and relevant VM logs. Restrict access to evidence; do not paste the key into tickets. Notify incident lead, privacy/DPO, legal, Finance and customer-success owners.
2. **Stop further data exposure without breaking the report job.** Apply a temporary explicit deny for `GetObject` on `learnapp-user-exports` to the compromised IAM user/key context or quarantine the bucket behind a controlled incident role, after confirming with data owners. If daily customer exports are contractually required, switch delivery to a clean replacement role first and verify downstream consumers. Preserve evidence and record the exact cutover time.
3. **Build a replacement workload identity.** Attach an instance profile role to the report-exporter VM (or move the job to a managed runtime with task/instance role). Grant only `s3:ListBucket` on the required bucket prefixes and `s3:PutObject` on the required report object prefixes. Do not grant user-export reads, `ListAllMyBuckets`, IAM self-management or access-key actions. Require IMDSv2.
4. **Deploy and test without cutting the old credential.** Configure the job to use the AWS SDK default credential chain and instance profile; remove static key config. Run a controlled export to a test prefix, verify object ownership/encryption and downstream read with a separate consumer role, then run one scheduled production export and compare checksums/row counts. Confirm CloudTrail principal is the new role and source is the VM.
5. **Cut access.** Once step 4 passes and the next production schedule is healthy, set both the originally leaked access key and the attacker-created key to `Inactive`. Confirm the report job still succeeds under the instance role; monitor `AccessDenied`, missing report alarms and downstream acknowledgements.
6. **Delete credentials.** After the observation window and evidence capture, delete both access keys. Remove the IAM user's policy and delete the user after verifying no other dependency exists. Search repositories, VM images, backups, CI variables and logs for copies. Rotate any other secrets exposed on the compromised host.
7. **Close the incident only after scope work.** Review all CloudTrail events and S3 data events from first exposure through containment; inspect accessed objects, object versions and possible persistence. Notify affected parties/regulators if required by the privacy assessment. Enable alert routing to an owned on-call channel and test it.

The exact access cut is step 5; credential deletion is step 6. The job is not allowed to keep a long-lived key in its end state.

## Detection rule (CloudTrail Lake SQL)

This detects use of the report-export user outside the known workload NAT, plus access-key creation and reads of the personal-data bucket. It uses fields present in the supplied CloudTrail records (`eventSource`, `eventName`, `sourceIPAddress`, `userIdentity`, `requestParameters`).

```sql
SELECT eventTime, eventSource, eventName, sourceIPAddress,
       userAgent, errorCode, requestParameters
FROM <cloudtrail_event_data_store>
WHERE eventTime >= '2026-07-04T00:00:00Z'
  AND (
    (userIdentity.userName = 'svc-report-export'
      AND sourceIPAddress <> '192.0.2.200')
    OR (eventSource = 'iam.amazonaws.com'
      AND userIdentity.userName = 'svc-report-export'
      AND eventName IN ('CreateAccessKey','UpdateAccessKey','DeleteAccessKey'))
    OR (eventSource = 's3.amazonaws.com'
      AND eventName = 'GetObject'
      AND requestParameters.bucketName = 'learnapp-user-exports')
  )
ORDER BY eventTime DESC;
```

Operationally, alert immediately on non-NAT use and any IAM key-management event. The user-export `GetObject` condition is intentionally high signal and should be separately allowlisted for the approved consumer role if legitimate reads exist.

## Manager update (5 lines)

A long-lived report-export AWS key was exposed in a public GitHub commit on 7 July and used from unrecognised hosts. The actor successfully read user-export CSVs for 6–9 July and created another access key; attempted privilege escalation and EC2 launches were denied. We are preserving evidence, restricting further access and migrating the nightly job to an instance role before disabling both keys. We still need to complete data-access scoping, credential removal, host/repository searches and privacy impact assessment. Please involve the privacy/DPO and legal teams now, and alert Finance/customer success about possible export disruption during cutover.
