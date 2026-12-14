# syntax=docker/dockerfile:1
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/control ./cmd/control

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gosu \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/dn42 dn42 \
    && install -d -o dn42 -g dn42 /var/lib/dn42
COPY --from=build /out/control /usr/local/bin/control
COPY deploy/docker/control-entrypoint.sh /usr/local/bin/control-entrypoint
RUN chmod 0755 /usr/local/bin/control-entrypoint
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/control-entrypoint"]
