# syntax=docker/dockerfile:1
# Single binary: `autopeer serve` for the control plane, `autopeer agent` on a
# router. The image starts the control plane by default.
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/autopeer ./cmd/autopeer

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl gosu \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/dn42 dn42 \
    && install -d -o dn42 -g dn42 /var/lib/dn42
COPY --from=build /out/autopeer /usr/local/bin/autopeer
COPY deploy/docker/autopeer-entrypoint.sh /usr/local/bin/autopeer-entrypoint
RUN chmod 0755 /usr/local/bin/autopeer-entrypoint
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/autopeer-entrypoint"]
CMD ["serve", "-listen", "0.0.0.0:8080", "-db", "/var/lib/dn42/control.db"]
