path "sys/audit" { capabilities = ["read", "sudo"] }
path "sys/auth" { capabilities = ["read"] }
path "sys/config/state/sanitized" { capabilities = ["read"] }
path "auth/token/accessors" { capabilities = ["list", "sudo"] }
path "auth/token/lookup-accessor" { capabilities = ["update"] }
path "identity/mfa/login-enforcement" { capabilities = ["list"] }
path "identity/mfa/login-enforcement/+" { capabilities = ["read"] }
