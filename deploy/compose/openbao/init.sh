#!/bin/sh
# One-shot, idempotent: init and unseal, enable Transit, create the key, write the policies,
# create PERIODIC tokens for the issuer and for rotation, write them as files for *_FILE settings.
# The root token stays in the admin volume; the issuer never sees it.
set -eu
export BAO_ADDR=http://openbao:8200
ADMIN=/admin TOK=/tokens

i=0
until wget -qO- "$BAO_ADDR/v1/sys/health?uninitcode=200&sealedcode=200&standbyok=true" >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "openbao not reachable" >&2; exit 1; }; sleep 1
done

if [ ! -s $ADMIN/init.json ]; then
  echo "init: initializing"
  bao operator init -key-shares=1 -key-threshold=1 -format=json > $ADMIN/init.json
fi
flat=$(tr -d '\n ' < $ADMIN/init.json)
echo "$flat" | sed -n 's/.*"unseal_keys_b64":\["\([^"]*\)".*/\1/p' > $ADMIN/unseal.key
echo "$flat" | sed -n 's/.*"root_token":"\([^"]*\)".*/\1/p' > $ADMIN/root.token
chmod 600 $ADMIN/init.json $ADMIN/root.token; chmod 644 $ADMIN/unseal.key   # test only: server runs as another uid
[ -s $ADMIN/unseal.key ] || { echo "no unseal key" >&2; exit 1; }
if wget -qO- "$BAO_ADDR/v1/sys/seal-status" | grep -q '"sealed":true'; then
  echo "init: unsealing"; bao operator unseal "$(cat $ADMIN/unseal.key)" >/dev/null
fi
i=0
until wget -qO- "$BAO_ADDR/v1/sys/health" >/dev/null 2>&1; do
  i=$((i+1)); [ $i -gt 60 ] && { echo "openbao not active" >&2; exit 1; }; sleep 1
done
export BAO_TOKEN=$(cat $ADMIN/root.token)

bao secrets list -format=json | grep -q '"transit/"' || bao secrets enable transit
bao read transit/keys/piko-jwt >/dev/null 2>&1 || \
  bao write -f transit/keys/piko-jwt type=ecdsa-p256 exportable=false allow_plaintext_backup=false
bao policy write piko-issuer        /policies/issuer-sign.hcl
bao policy write piko-issuer-rotate /policies/issuer-rotate.hcl

mk() { # name policy file
  if [ -s "$TOK/$3" ]; then echo "init: $1 token exists"; return; fi
  bao token create -orphan -no-default-policy -policy="$2" -period=720h -display-name="$1" -format=json \
    | tr -d '\n ' | sed -n 's/.*"client_token":"\([^"]*\)".*/\1/p' > "$TOK/$3"
  chmod 444 "$TOK/$3"   # test stack only: the issuer runs as another uid
  echo "init: $1 token written"
}
mk issuer piko-issuer issuer.token
mk issuer-rotate piko-issuer-rotate rotate.token
echo "init: done"
