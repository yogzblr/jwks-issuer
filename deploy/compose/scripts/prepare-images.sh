#!/bin/sh
# Make sure the base images exist locally. Docker Hub rate-limits anonymous pulls (HTTP 429), so a missing
# image is pulled from Docker Hub first and, failing that, from the AWS public mirror and re-tagged.
set -eu
want() { # image  mirror-name
  if docker image inspect "$1" >/dev/null 2>&1; then return 0; fi
  if docker pull -q "$1" >/dev/null 2>&1; then return 0; fi
  echo "docker hub refused $1; trying public.ecr.aws mirror" >&2
  docker pull -q "public.ecr.aws/docker/library/$2" >/dev/null && docker tag "public.ecr.aws/docker/library/$2" "$1"
}
want golang:1.25.5 golang:1.25.5
want golang:1.25.5-alpine3.22 golang:1.25.5-alpine3.22
want alpine:3.22 alpine:3.22
want alpine:latest alpine:latest
want nginx:1.27.5-alpine nginx:1.27.5-alpine
want postgres:18.7-alpine postgres:18.7-alpine
