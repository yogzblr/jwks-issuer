# Builds one of the small stdlib-only test programs: docker build --build-arg PROG=echo .
FROM golang:1.25.5-alpine3.22 AS build
ARG PROG
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -o /out/prog ./${PROG}

FROM alpine:3.22
RUN adduser -D -u 10001 app
COPY --from=build /out/prog /usr/local/bin/prog
USER 10001
ENTRYPOINT ["/usr/local/bin/prog"]
