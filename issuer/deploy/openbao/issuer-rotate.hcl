# Separate policy for the rotation token: rotate the key and create it when missing.
# Never given to the runtime signing path.
path "transit/keys/piko-jwt"        { capabilities = ["create", "update", "read"] }
path "transit/keys/piko-jwt/rotate" { capabilities = ["update"] }
path "auth/token/renew-self"        { capabilities = ["update"] }
path "auth/token/lookup-self"       { capabilities = ["read"] }
