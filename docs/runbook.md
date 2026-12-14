# dn42 Autopeer Runbook

Operator guide for the Go control plane and node agent. Paths and flag names
match the binaries in this repository.

## 1. Processes and minimum deployment

Control plane (`control`):

```sh
control \
  -listen 127.0.0.1:8080 \
  -db /var/lib/dn42/control.db \
  -api-token "$ADMIN_TOKEN" \
  -domain peer.example.net \
  -kioubit-key /etc/dn42/kioubit.pem \
  -kioubit-login-url https://auth.kioubit.dn42/ \
  -registry-repo /var/lib/dn42/registry.git \
  -registry-remote https://git.dn42.dev/dn42/registry.git \
  -roa-file /var/lib/dn42/roa.json \
  -registry-poll 15m
```

- `-api-token` empty disables `/api/v1`; agents and the user portal still work.
- `-kioubit-key` + `-domain` enable ASN login; without them only `-demo-asn`
  (insecure) or direct admin API access is possible.
- `-demo-asn 4242420090 -cookie-insecure` enables the one-click demo login.
- `-registry-repo` empty runs without facts: as-set peers are rejected with
  400 and every ROA verdict is `unknown`.
- Put the listener behind TLS; `/metrics` and `/api/v1` should not be exposed
  to the public internet without a reverse proxy and network policy.

### TLS and mutual TLS

`deploy/tls/gen-certs.sh [dir]` creates a demo CA, a control certificate
(SAN: `control`, `localhost`, `127.0.0.1`) and an agent client certificate.
Enable TLS/mTLS on the control plane:

```sh
control ... \
  -tls-cert /etc/dn42/tls/server.pem \
  -tls-key  /etc/dn42/tls/server-key.pem \
  -tls-client-ca /etc/dn42/tls/ca.pem   # omit for server-only TLS
```

Agent side (`agent.json`):

```json
"tls": {
  "ca_file": "/etc/dn42/tls/ca.pem",
  "cert_file": "/etc/dn42/tls/agent.pem",
  "key_file": "/etc/dn42/tls/agent-key.pem",
  "server_name": "control"
}
```

`control_url` must be `https://…` when TLS settings are present. With
`-tls-client-ca`, client certificates are verified when presented and the
agent API (`/api/agent/v1/`) rejects requests without one; the browser portal
and `/healthz` stay reachable without a client certificate on the same
listener. For a stricter setup, terminate TLS in a reverse proxy and scope
mTLS there instead.

### systemd

Units live in `deploy/systemd/`:

```sh
install -m 0755 bin/control bin/agent /usr/local/bin/
useradd --system --home /var/lib/dn42 dn42
install -d -o dn42 -g dn42 /var/lib/dn42
install -m 0640 deploy/systemd/control.env.example /etc/dn42/control.env
install -m 0644 deploy/systemd/dn42-control.service /etc/systemd/system/
install -m 0644 deploy/systemd/dn42-agent.service /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now dn42-control dn42-agent
```

The agent unit runs as root (it calls `wg-quick`/`birdc`) but restricts writes
to `/etc/wireguard`, `/etc/bird/dn42` and `/var/lib/dn42-agent`.

### docker compose

```sh
cd deploy/compose
../tls/gen-certs.sh certs
(umask 077; wg genkey > wireguard.key)   # keep the matching `wg pubkey` in the node record
cp agent.json.example agent.json        # set the token of the node you create
ADMIN_TOKEN=... docker compose up -d --build
```

The control container terminates mTLS for the agent API and leaves the portal
reachable over TLS without a client certificate. The agent container runs BIRD
in the same namespace so `birdc configure` reaches a live daemon.
Create the node through `https://127.0.0.1:8443/admin` (Basic auth: any user,
password = `ADMIN_TOKEN`) or the admin API, then put the returned token into
`agent.json` and restart the agent. Bring your own `roa.json`; without it the
registry feed starts degraded.

Agent (`agent`, run as root on the router):

```json
{
  "agent_id": "sin1",
  "control_url": "https://control.example.net",
  "token": "<node token>",
  "data_dir": "/var/lib/dn42-agent",
  "apply": {
    "wireguard_dir": "/etc/wireguard",
    "bird_dir": "/etc/bird/dn42"
  }
}
```

The agent only writes inside `wireguard_dir` and `bird_dir`; BIRD files keep
group ownership for the BIRD daemon.

The node's WireGuard private key comes from `apply.wireguard_private_key_file`
(default `$data_dir/wireguard.key`, root-only). The control plane only ever
sees the `{{WG_PRIVATE_KEY}}` placeholder; the agent substitutes the key before
hashing and writing, so drift detection compares against the real bytes. A
missing or malformed key file stops the agent at startup instead of writing a
config that `wg-quick` cannot load.

## 2. Metrics

Scrape `GET /metrics` on the control listener.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `dn42_queue_depth` | gauge | `node` | pending + running jobs for the node |
| `dn42_work_enqueued_total` | counter | `node` | desired-state pushes accepted |
| `dn42_work_leased_total` | counter | `node` | jobs handed to an agent |
| `dn42_lease_reclaimed_total` | counter | `node` | leases expired without a report |
| `dn42_apply_failures_total` | counter | `node`, `phase` | failed applies by pipeline phase |
| `dn42_apply_reverted_total` | counter | `node` | failed applies rolled back successfully |
| `dn42_apply_success_total` | counter | `node` | successful applies |
| `dn42_apply_unchanged_total` | counter | `node` | successful applies that were no-ops |
| `dn42_drift_reports_total` | counter | `node` | reports where the agent saw drift |
| `dn42_drift_files_total` | counter | `node` | missing + modified files in those reports |
| `dn42_pending_journal_total` | counter | `node` | reports with a crash journal pending |
| `dn42_report_stale_total` | counter | `node` | reports ahead of the desired revision |
| `dn42_dead_letters` | gauge | `node` | dead-lettered jobs (no automatic retry) |
| `dn42_sessions_purged_total` | counter | – | expired sessions removed by housekeeping |
| `dn42_challenges_purged_total` | counter | – | expired auth challenges removed |
| `dn42_housekeeping_failures_total` | counter | – | purge failures |
| `dn42_registry_ready` | gauge | – | 1 when registry facts are loaded |
| `dn42_registry_snapshot_age_seconds` | gauge | – | age of the loaded snapshot |
| `dn42_registry_refresh_total` | counter | `result`, `stage` | refresh attempts (`stage=load` on success) |

Useful expressions:

```promql
# nodes with queued work
dn42_queue_depth > 0

# apply failures in the last 15 minutes
sum by (node, phase) (increase(dn42_apply_failures_total[15m]))

# drift volume
sum by (node) (increase(dn42_drift_reports_total[1h]))

# stale registry
time() - dn42_registry_snapshot_age_seconds > 3600
```

Suggested alerts: `dn42_registry_ready == 0` for 5m; `dn42_queue_depth > 5`
for 10m; any `phase=rollback` failure; `dn42_lease_reclaimed_total` growth
without a matching agent outage.

## 3. Failure playbooks

### Agent offline / no work

1. `dn42_queue_depth{node}` stays > 0 and `dn42_work_leased_total` stops.
2. Check the agent process, token (`nodes.token`), TLS reachability, and
   `control_url`.
3. Pending work survives restarts; the agent picks it up on reconnect. If the
   agent was down longer than the lease TTL (75s), `Reap` requeues the job.

### Apply failed by phase

- `precheck`: generated file rejected before touching production. Inspect the
  report `output`; usually a renderer/config bug, nothing changed on disk.
- `stage`/`commit`: filesystem problem (permissions, disk full, path outside
  managed dirs). Production files are either old or fully new; the journal
  makes the next run converge.
- `activate`: `wg-quick up` or BIRD reload failed. Check `dn42_apply_reverted_total`
  and the report output; if `reverted` is false, read "rollback failed" below.
- `verify`: interface or BGP protocol did not come up. Check `wg show`,
  `birdc show protocols`, MTU, and link-local addressing.

### Rollback failed

The report has `reverted=false`. Keep the node's `state.json` and
`backup/<revision>/` for post-mortem. Manually restore the previous files and
run `wg-quick down/up` plus `birdc configure`, then trigger
`POST /api/v1/nodes/{id}/reconcile`.

### Drift

`dn42_drift_reports_total` grows when an operator edits managed files or the
node reboots without interfaces. The next apply rewrites only drifted files and
restarts only the affected tunnels. Files without the
`# Managed by dn42-control;` header are never touched.

### Token rotation

1. Open `/admin` (Basic auth password = `-api-token`) and use "轮换 token" for
   the node, or `POST /api/v1/nodes/<id>/rotate-token`.
2. Copy the new token into the node's `agent.json` and restart the agent.
3. The old token fails immediately: the agent will get 401 until it reconnects
   with the new value. Confirm `dn42_work_leased_total` resumes.

### Expired sessions and challenges

`-cleanup-interval` (default 10m) purges expired rows. Confirm with
`dn42_sessions_purged_total` / `dn42_challenges_purged_total`; failures are
counted in `dn42_housekeeping_failures_total`.

### Stale revision (409)

Two control replicas raced: one pushed revision N+1 while the other still had
N. The peer/portal change is already stored; call `reconcile` for that node.
SQLite serialises writers, so this is rare.

### Dead letters

`dn42_dead_letters{node}` > 0 means a job exhausted its retries. Inspect with:

```sh
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "$CONTROL/api/v1/nodes/<node>/dead"
```

The response includes the dead jobs (work payload, attempts) and the last
accepted report. Fix the cause (bad peer input, BIRD failure, missing files),
then `POST /api/v1/nodes/<node>/reconcile` to push a fresh revision. Dead
letters never retry on their own.

### User login / portal

- `/login` verifies Kioubit params/signature, a 60s replay window, the
  configured `-domain`, and a one-time challenge; the session is an HttpOnly
  cookie stored in SQLite.
- Users create peers through preview → confirm; ownership is the verified ASN.
- Node registration is requested from `/portal` and must be approved with
  `POST /api/v1/node-requests/{id}/approve` (or the `/admin` HTML page, which
  shows the agent token once).

### Registry / ROA outage

`dn42_registry_ready=0` or `dn42_registry_refresh_total{result="failure"}`.
The control plane keeps the last good facts (no swap on failure). If it started
degraded, peer mutations return 503 until a refresh succeeds. Fix the mirror or
ROA path; no restart is required. `as-set` peers are rejected while facts are
unavailable.

### SQLite locked

The store uses WAL, a 5s busy timeout and immediate transactions. Sustained
`database is locked` means another process holds a long write, or the database
is on a network filesystem. Keep SQLite on local disk; move to PostgreSQL for
multiple hosts.

## 4. Restart, backup, restore

Use the scripts so every snapshot is verified and every restore is reversible:

```sh
# online snapshot: VACUUM INTO + PRAGMA integrity_check + .sha256
sudo -u dn42 ./scripts/backup.sh /var/lib/dn42/control.db /var/backups/dn42

# stop the control plane first; the script refuses to swap a database that a
# process still has open (FORCE=1 overrides)
systemctl stop dn42-control
sudo -u dn42 ./scripts/restore.sh /var/backups/dn42/control-<stamp>.db /var/lib/dn42/control.db
systemctl start dn42-control
```

The restore moves the previous database (and any `-wal`/`-shm`) to
`control.db.pre-restore.<stamp>`; `mv` it back to roll back. A full drill that
also re-applies and BIRD-parses the restored state is `./scripts/drill.sh`.

Agent side: copy `state.json` and `backup/` from `data_dir`. On restart the
agent reports the pending journal (if any) and the control plane rolls it back
before the next apply.

## 5. One-command demo

```sh
make demo                 # or ./scripts/demo.sh
PORT=18090 make demo      # another port
KEEP=1 ./scripts/demo.sh  # leave control + agent running
```

The script builds both binaries, creates a temporary registry repository and
ROA dump, writes stub `wg-quick`/`wg`/`birdc` commands, starts control with
`-demo-asn`, registers a node, logs in through `/demo/login`, previews and
creates a peer, and waits for `dn42_apply_success_total`. It only writes inside
a temp directory and cleans up on exit.

Demo-only switches that must never appear in production: `-demo-asn`,
`-cookie-insecure`, agent `allow_plaintext_control`.

## 6. Capacity and limits
- Protocol work payload: at most 1024 files and 8 MiB, i.e. roughly 512 peers
  per node (each peer has a WireGuard file plus a BIRD snippet).
- WireGuard port pool: `20000-29999` per node unless peers pin a port.
- Dead-letter list: newest 10 jobs per node; they are not retried
  automatically. Fix the cause and call `reconcile`.
- Registry refresh: every `-registry-poll` (default 15m); ROA reloads with it.

## 7. Security notes

- Agent and portal endpoints use bearer tokens; compare is constant time.
  Rotate by updating `nodes.token` and the agent config together. User
  sessions are HttpOnly, SameSite=Lax cookies stored in SQLite.
- Node tokens are never serialised by `/api/v1/nodes`.
- Run the agent as root only because `wg-quick`/`birdc` require it; it refuses
  paths outside the configured directories.
- Metrics expose node ids and counts only; still keep them internal.

## 8. PostgreSQL migration

See the package comment in `internal/control/store/store.go` for the exact
DDL/driver differences. In short: keep the partial unique indexes and
`UPDATE ... WHERE state='pending'` lease claim, replace `MAX(a,b)` with
`GREATEST`, use BIGINT milliseconds, and switch schema management to
goose/atlas.
