# piko-issuer image: static binary on distroless (no shell, no package manager), non-root, read-only root filesystem.
# Build context: the issuer/ directory. If a vendor/ directory exists (see deploy/compose/scripts/prepare-issuer.sh) it is used
# instead of downloading modules, for networks that cannot reach the Go proxy from inside a build.
FROM golang:1.26.12 AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
RUN set -e; F=""; [ -d vendor ] && F="-mod=vendor"; \
    CGO_ENABLED=0 go build $F -trimpath -ldflags "-s -w -X github.com/yogzblr/jwks-issuer/issuer/internal/version.Version=${VERSION}" \
      -o /out/piko-issuer ./cmd/piko-issuer

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/piko-issuer /piko-issuer
USER 65532:65532
EXPOSE 8080 8081 8443 9090
ENTRYPOINT ["/piko-issuer"]
