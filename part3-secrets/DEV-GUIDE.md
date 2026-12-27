# Add a new secret in 3 steps

1. **Declare the reference, not the value.** In the service's environment overlay, add an ExternalSecret mapping to the approved path `/<environment>/<service>/<purpose>` and the required JSON property. Include owner, purpose and rotation interval in the service inventory. Do not commit the value or ask platform to receive it in chat.
2. **Create the value in the approved secret manager.** An authorised service owner enters it directly into AWS Secrets Manager using SSO/MFA and the service-specific path. Production values are visible only to the designated service owner/break-glass role; developers can see metadata and sync status, not production values they do not need.
3. **Open a PR and verify delivery.** CI checks schema, secret scanning and policy; Argo CD syncs the ExternalSecret. Confirm ESO Ready and the application health check. If the value changes, use the documented rotation flow; do not manually restart pods or copy values into Kubernetes by hand.

A standard non-production secret can be shipped the same day. Production write access is audited and restricted; the developer does not need to see an existing production value to reference it.
