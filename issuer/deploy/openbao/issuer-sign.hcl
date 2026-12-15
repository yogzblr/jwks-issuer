# Runtime policy for the issuer: sign with and read the Transit key, nothing else.
# Used with a periodic token created with -no-default-policy, so renewal is listed explicitly.
path "transit/sign/piko-jwt"   { capabilities = ["update"] }
path "transit/sign/piko-jwt/*" { capabilities = ["update"] }
path "transit/keys/piko-jwt"   { capabilities = ["read"] }
path "auth/token/renew-self"   { capabilities = ["update"] }
path "auth/token/lookup-self"  { capabilities = ["read"] }
