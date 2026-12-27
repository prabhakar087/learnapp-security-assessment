# Zero-downtime PostgreSQL credential rotation

## Critical design constraint

The application reads `DB_USER` and `DB_PASSWORD` once at process start and keeps connection pools open for hours. Updating a Kubernetes Secret does not change the process environment or existing connections. A single-user password flip would break new connections from old pods. Therefore use Secrets Manager's **alternating-users** rotation strategy: two database principals with equivalent, narrowly scoped grants (`orders_app` and its alternate), not an immediate password replacement on one login. The secret JSON must contain `username` and `password`; the rotation Lambda creates/updates the inactive alternate principal and moves `AWSCURRENT` only after it can authenticate.

## Exact sequence

1. Confirm RDS automated backups/PITR, current grants, pool size, max connections, deployment readiness and a tested rollback. Confirm both DB users have identical application grants and neither is a superuser.
2. Seed Secrets Manager with the current credential and configure the approved alternating-users rotation Lambda. Validate its network access to RDS, TLS, IAM permissions and CloudWatch alarms. Do not start automatic rotation until the first manual test succeeds.
3. Trigger a test rotation in staging. Confirm the inactive user is provisioned, the new credential authenticates, `AWSCURRENT` changes only after the test step, and the previous user remains valid.
4. ESO polls every five minutes and updates the `orders-db` Kubernetes Secret. Reloader observes the Secret change and triggers a rolling restart. `maxUnavailable: 0`, `maxSurge: 1`, readiness probe and sufficient cluster capacity preserve availability.
5. New pods start with the new `DB_USER`/`DB_PASSWORD`; old pods continue to use the old user and their existing pools. Wait until every new pod is Ready, synthetic transactions pass, error rate/latency are normal, and DB `pg_stat_activity` shows no sessions for the old user from the old ReplicaSet.
6. Drain and terminate old pods only after readiness and metrics are green. Keep the old alternating principal valid as the previous user; do not revoke it at the same time as the rollout. Confirm new connections succeed for at least the longest expected pool/retry window.
7. Allow the rotation Lambda's next scheduled cycle to alternate users. Alert on rotation failure, ESO sync age, rollout stall, authentication failures and DB connection exhaustion.

## Rollback

If the new user cannot connect, pause rollout, keep old pods and old DB principal alive, restore the previous secret version as `AWSCURRENT`, wait for ESO sync, then roll back the Deployment. Do not delete or disable the previous user until old pods are gone and the rollback window expires. If a database-side change was partial, follow the Lambda's tested `setSecret/testSecret/finishSecret` rollback procedure; do not hand-edit secret stages without recording the version IDs.

## Required checks

- `kubectl -n orders get externalsecret orders-db` reports Ready and recent refresh.
- `kubectl -n orders rollout status deploy/orders-api` succeeds and all 3 replicas are Ready.
- A synthetic read/write transaction and application auth metrics succeed.
- `pg_stat_activity` shows only the new application principal after drain; active connection count remains below the RDS limit.
- CloudTrail shows Secrets Manager rotation activity by the rotation role; no pod or CI principal can write the secret.

No live rotation is executed in this take-home. `rotation_lambda_arn` is an explicit input because the exercise provides no deployed/approved rotation Lambda artifact; do not invent one or claim that the Terraform deploys it.
