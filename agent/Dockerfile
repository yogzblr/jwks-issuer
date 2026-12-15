# piko-tunnel image: static binary on scratch, non-root, no shell. Build context is the agent module
# (or the generated copy with vendor/, see deploy/compose/scripts/prepare-agent.sh).
# Base image digests are not pinned here because the sandbox could not resolve them; pin
# golang by digest in a real pipeline (see docs/NOTES.md, session 6).
FROM golang:1.25.5-alpine3.22 AS build
ARG VERSION=0.1.0
WORKDIR /src
COPY . .
RUN set -eu; flags=""; if [ -d vendor ]; then flags="-mod=vendor"; fi; \
    CGO_ENABLED=0 go build $flags -trimpath \
      -ldflags "-s -w -X github.com/yogzblr/jwks-issuer/agent/internal/version.Version=${VERSION}" \
      -o /out/piko-tunnel ./cmd/piko-tunnel; \
    mkdir -p /out/state

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/piko-tunnel /piko-tunnel
# The only writable path is the credential directory (a volume mounted over it keeps this ownership).
COPY --from=build --chown=65532:65532 /out/state /var/lib/piko-tunnel
USER 65532:65532
EXPOSE 9100
ENTRYPOINT ["/piko-tunnel"]
