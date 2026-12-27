# Cloudflare Pro zone rules. Provider pinned by the supplied exercise (~> 4.52).
terraform {
  required_version = ">= 1.5.0"
  required_providers {
    cloudflare = { source = "cloudflare/cloudflare", version = "~> 4.52" }
  }
}
variable "zone_id" {
  type        = string
  description = "Cloudflare zone id for learnapp.example"
  default     = "0123456789abcdef0123456789abcdef"
}

resource "cloudflare_ruleset" "custom_waf" {
  zone_id = var.zone_id
  name    = "learnapp custom WAF"
  description = "Consolidated custom rules; managed rules remain enabled for all paths"
  kind    = "zone"
  phase   = "http_request_firewall_custom"

  # No broad skip rules: managed WAF remains active for API, blog and admin paths.
  # 2: Explicitly block legacy API, dotfiles and common sensitive probes.
  rules {
    description = "Block dotfiles and sensitive configuration probes"
    expression  = "(http.request.uri.path contains \"/.env\") or (http.request.uri.path contains \"/.git\") or (http.request.uri.path contains \"wp-config\") or (http.request.uri.path contains \"/phpinfo.php\")"
    action = "block"
    enabled = true
  }
  # 3
  rules {
    description = "Block XML-RPC"
    expression = "(http.request.uri.path eq \"/blog/xmlrpc.php\")"
    action = "block"
    enabled = true
  }
  # 4: only clearly non-browser tools; never block generic okhttp on mobile API paths.
  rules {
    description = "Block command-line clients on WordPress only"
    expression = "(http.host eq \"www.learnapp.example\" and (http.user_agent contains \"curl/\" or http.user_agent contains \"Go-http-client\"))"
    action = "managed_challenge"
    enabled = true
  }
  # 5: sanctioned countries policy retained; revisit business/legal basis regularly.
  rules {
    description = "Block sanctioned countries"
    expression = "(ip.src.country in {\"KP\" \"IR\" \"SY\" \"CU\"})"
    action = "block"
    enabled = true
  }
  # 6: dot path PHP uploads should never execute; block all PHP under uploads.
  rules {
    description = "Block PHP execution in WordPress uploads"
    expression = "(http.host eq \"www.learnapp.example\" and starts_with(http.request.uri.path, \"/blog/wp-content/uploads/\") and http.request.uri.path contains \".php\")"
    action = "block"
    enabled = true
  }
  # 7: challenge WordPress login (GET and POST); office bypass only for known office IPs.
  rules {
    description = "Challenge WordPress login outside office"
    expression = "(http.host eq \"www.learnapp.example\" and http.request.uri.path eq \"/blog/wp-login.php\" and not ip.src in {192.0.2.0/28})"
    action = "managed_challenge"
    enabled = true
  }
  # 8: block WebDAV methods.
  rules {
    description = "Block WebDAV methods"
    expression = "(http.request.method in {\"PROPFIND\" \"MKCOL\" \"COPY\" \"MOVE\"})"
    action = "block"
    enabled = true
  }
  # 9: block obsolete API version.
  rules {
    description = "Block legacy API v0"
    expression = "(starts_with(http.request.uri.path, \"/api/v0/\"))"
    action = "block"
    enabled = true
  }
  # 10: reject empty UA only on the blog, not API/mobile clients.
  rules {
    description = "Block empty user agent on WordPress"
    expression = "(http.host eq \"www.learnapp.example\" and http.user_agent eq \"\")"
    action = "block"
    enabled = true
  }
  # 11: PHP endpoints outside the blog.
  rules {
    description = "Block PHP outside WordPress"
    expression = "(http.request.uri.path contains \".php\" and not starts_with(http.request.uri.path, \"/blog/\"))"
    action = "block"
    enabled = true
  }
  # 12: known high-confidence old IOC set consolidated.
  rules {
    description = "Block legacy high-confidence IOCs"
    expression = "(ip.src in {198.18.0.10 198.18.0.11 198.18.0.12 198.18.1.20 198.18.1.21 198.18.2.30})"
    action = "block"
    enabled = true
  }
  # 13: suspicious SQLi/traversal/JNDI probes. Keep narrow; app-side parameterisation is required.
  rules {
    description = "Challenge obvious injection probes on API"
    expression = "(starts_with(http.request.uri.path, \"/api/\") and (http.request.uri.query contains \"union%20select\" or http.request.uri.query contains \"%27%20or\" or http.request.uri.query contains \"..%2f\" or http.user_agent contains \"$${jndi:\"))"
    action = "managed_challenge"
    enabled = true
  }
  # Obsolete ASN rule removed; eight custom-rule slots remain unused under the Pro cap.
}

resource "cloudflare_ruleset" "rate_limit" {
  zone_id = var.zone_id
  name    = "learnapp rate limits"
  description = "IP+colo limits; authoritative account quotas remain in applications"
  kind    = "zone"
  phase   = "http_ratelimit"

  rules {
    description = "Login rate limit"
    expression = "(starts_with(http.request.uri.path, \"/api/v1/auth/\"))"
    action = "block"
    ratelimit {
      characteristics = ["ip.src", "cf.colo.id"]
      period = 60
      requests_per_period = 60
      mitigation_timeout = 600
    }
    enabled = true
  }
}
