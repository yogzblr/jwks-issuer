#!/bin/sh
# Server-mode OpenBao with auto-unseal from the admin volume (test only): after a container
# restart (scenario E-11) the server unseals itself again once init has stored the key.
bao server -config=/openbao/config/config.hcl &
PID=$!
(
  while kill -0 "$PID" 2>/dev/null; do
    if [ -s /admin/unseal.key ]; then
      st=$(wget -qO- http://127.0.0.1:8200/v1/sys/seal-status 2>/dev/null || true)
      case "$st" in
        *'"initialized":true'*'"sealed":true'*)
          BAO_ADDR=http://127.0.0.1:8200 bao operator unseal "$(cat /admin/unseal.key)" >/dev/null 2>&1 || true ;;
      esac
    fi
    sleep 2
  done
) &
wait "$PID"
