# Network target design

## Target paths

```mermaid
flowchart LR
  U[Customers / mobile apps] --> CF[Cloudflare proxy + managed WAF]
  CF -->|HTTPS origin, Authenticated Origin Pulls / strict TLS| ALB[Public ALB]
  ALB --> ING[Ingress controller] --> API[API services on private EKS nodes]
  S[Staff laptops] --> ZT[Cloudflare Access + Google Workspace SSO/MFA]
  ZT --> TUN[Cloudflare Tunnel connector]
  TUN --> ADM[Private admin service]
  B[Blog visitors] --> CF
  CF -->|Tunnel, no inbound origin ports| WP[Private WordPress EC2]
  WP --> DB[(Private RDS / secrets manager)]
```

## Current bypasses and unacceptable design

1. The ALB hostname is internet reachable because its SG admits `0.0.0.0/0:443`; anyone can bypass Cloudflare WAF. QA mobile builds intentionally use that hostname.
2. WordPress has a public IP and admits `80/443` from the internet, so DNS proxying is not an origin access control. Port 80 also permits cleartext origin traffic.
3. WordPress SSH `22` is open to the world for an agency. Use SSM Session Manager with MFA/short-lived access or a tightly controlled bastion; no public SSH.
4. `admin.learnapp.example` shares the public ALB and the admin tool has local accounts/no MFA. Cloudflare Access with Google Workspace SSO, MFA, device posture and short sessions should front a private origin; remove local password auth where possible.
5. TLS mode is `Full`, not `Full (strict)`. Enforce strict origin certificate validation and use Authenticated Origin Pulls (or a per-origin client certificate) in addition to source-IP restrictions.
6. The ALB's wildcard certificate is served to direct clients, helping scanners associate the origin with the public hostname. Cloudflare-only ingress reduces exposure; certificate visibility alone is not an access control.

## Chosen origin controls and trade-offs

- **ALB:** restrict SG ingress to the complete, maintained Cloudflare IPv4/IPv6 ranges and enable Authenticated Origin Pulls; use Full (strict). Cloudflare IP ranges change, so automate refresh/alerting and test before applying. This is straightforward on Pro but CIDR allowlisting alone trusts all Cloudflare customers and must be paired with origin authentication.
- **Blog:** migrate to Cloudflare Tunnel and remove inbound SG rules/public IP. Tunnel avoids inbound allowlists and hides the origin, but introduces a connector dependency; run two connectors across failure domains and monitor health. Rebuild the currently compromised VM before reconnecting.
- **Admin:** Cloudflare Access + Google Workspace SSO/MFA, private service behind Tunnel or internal ALB; separate admin identity policy from customer WAF rules. This avoids trusting office IPs as identity.
- **QA:** stop direct-ALB testing now; provide a staging hostname behind Cloudflare. The production mobile app cannot be changed for three months, but its production hostname already uses Cloudflare. Maintain a temporary, logged QA exception only if unavoidable, with short expiry and dedicated staging origin—not a public production bypass.

The supplied SG file covers IPv4 Cloudflare ranges; before apply, add the current published IPv6 ranges if the ALB has IPv6 ingress, and validate SG quotas. No inbound rule is required on the Tunnel-only blog SG.
