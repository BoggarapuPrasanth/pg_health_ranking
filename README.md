# pg-health-rank

`pg-health-rank` 0.8.0 is a read-only PostgreSQL and Linux assessment CLI. It collects
configuration and runtime evidence, checks `pg_hba.conf` through
`pg_hba_file_rules`, reviews Linux VM/kernel settings, and produces a ranked,
prioritized health report.

The score is intended for triage and comparison, not certification. PostgreSQL
does not have one universally correct configuration: workload, recovery
objectives, HA topology, storage, container/cgroup limits, and organizational
controls matter. Every scored item therefore includes its evidence and a
recommendation; missing evidence lowers confidence rather than lowering the
score.

## What it checks

- **Reliability (30 points):** `fsync`, `full_page_writes`, commit durability,
  autovacuum/statistics, restart behavior, config parse errors, pending restart,
  XID wraparound headroom, invalid indexes, checksums, streaming-replica
  topology, synchronous-standby satisfaction, and optional PITR/HA policies.
- **Security (25 points):** HBA syntax, remote/local `trust`, MD5/cleartext
  password methods, overly broad unencrypted network rules, TLS posture, and
  SCRAM password-verifier policy.
- **Resources (25 points):** `shared_buffers`, `effective_cache_size`,
  `work_mem` concurrency envelope, `max_connections`, disk headroom, Linux
  overcommit, dirty-page thresholds, swappiness, explicit/transparent huge
  pages, System V memory, process/file limits, socket backlog, AIO capacity,
  NUMA zone reclaim, CPU governor, and storage scheduler/queue evidence.
- **Operations (20 points):** connection saturation, idle transactions,
  long transactions/queries, blockers, detailed logging posture, I/O timing,
  `pg_stat_statements`, replication lag and slot retention, archive failures,
  deadlocks, cache/temp usage, checkpoint pressure, table-maintenance proxies,
  and index candidates.

The host snapshot also records memory/swap pressure, OOM-kill counters, CPU
load, filesystem/mount details, pressure-stall information, and TLS certificate
expiration when the certificate is locally readable. The database snapshot
collects table dead-tuple/analyze estimates, large sequential-scan candidates,
unused/duplicate-index candidates, checkpoint statistics, blocking sessions,
and primary/standby replication state.

Every snapshot records each user table's heap, index, auxiliary, and total
bytes together with estimated rows and activity counters. A later snapshot can
therefore be compared with an older one to show absolute and percentage growth.
The assessment also identifies connection-pooler pressure from configured
capacity, utilization, and idle client backends.

Ranks are `A` (90–100), `B` (80–89), `C` (70–79), `D` (60–69), and `F` (<60).
Category deductions are capped, so one area cannot consume another area's
weight.

## What the snapshot collects

Collection is read-only. PostgreSQL evidence is gathered with `SELECT`
statements through `psql`; host evidence is read from operating-system files
and APIs. The raw JSON snapshot contains:

| Area | Evidence collected |
|---|---|
| Server identity | PostgreSQL version, database, current database size, connected role, recovery state, server address, data directory, HBA path, and postmaster start time |
| Configuration | Every visible row from `pg_settings`, including value, unit, source, context, default/reset value, and pending-restart state |
| Configuration files | HBA rules from `pg_hba_file_rules` and parse/application issues from `pg_file_settings` |
| Database activity | Connections by state, idle transactions, longest transaction/query, lock waits, blockers, client count, client addresses, and possible pooler signals |
| Database counters | Commits, rollbacks, cache reads/hits, temporary files/bytes, deadlocks, conflicts, and statistics-reset timestamps |
| Reliability | Checksum state, XID age, prepared transactions, invalid indexes, login-capable superusers, and WAL archive results |
| Replication and HA signals | Connected/streaming standbys, synchronous versus asynchronous state, peer application/address, write/flush/replay lag, byte gap, replication slots, inactive slots, retained WAL, standby WAL-receiver state/message age, standby replay delay, and paused replay |
| Checkpoints | Timed/requested checkpoints, checkpoint write/sync time, background writes, and backend fsync counters |
| Tables | Per-table heap, index, auxiliary and total bytes; estimated live/dead rows; scan counters; tuple changes; vacuum/analyze timestamps; and partition relationships |
| Index candidates | Large indexes with no scans in the current statistics window and structurally duplicate index groups |
| Observability | Logging parameters, query-text/query-ID settings, I/O timing, loaded extensions, `pg_stat_statements`, and `auto_explain` signals |
| PostgreSQL log files | When host access is available: resolved log directory, latest file metadata, and bounded counts of errors, fatal/panic messages, deadlocks, authentication failures, and statements logged at 1 second or longer. Raw log lines are not retained |
| Linux host | RAM and swap, load, uptime, VM pressure, OOM counter, sysctls, dirty-page controls, overcommit, swappiness, explicit and transparent huge pages, postmaster file/process/memlock limits, System V memory/semaphores, socket backlog, AIO use/capacity, NUMA nodes/zone reclaim, CPU governors, filesystem/mount details, block-device scheduler/queue values, and data-disk capacity |
| TLS | Certificate path, subject, issuer, expiration date, and days remaining when the certificate is readable locally |

`--hosttype` is mandatory for `collect` and `run`. Use `local` only when the
script itself runs on the database node. Use `remote-host` from an automation
node; OS and bounded log evidence are then collected from the explicit SSH
target, never from the automation node. The PostgreSQL DSN and SSH host are
separate because a DSN may point to a VIP, proxy, or load balancer.

### Amazon RDS and Aurora PostgreSQL

The collector detects Amazon RDS/Aurora PostgreSQL from RDS-specific roles and
settings exposed by the database. When detected, it automatically:

- labels the report as **Amazon RDS for PostgreSQL** or **Amazon Aurora PostgreSQL**;
- skips local filesystem and Linux kernel checks, even without `--no-os`;
- marks OS categories `N/A` and explains that host evidence belongs in Amazon
  RDS Enhanced Monitoring and CloudWatch;
- recommends accessing PostgreSQL logs through the RDS console/API or exporting
  them to CloudWatch Logs instead of suggesting a host filesystem path; and
- treats Multi-AZ as unknown until it is verified through the RDS console or
  `DescribeDBInstances`/`DescribeDBClusters`. An empty `pg_stat_replication`
  view is not treated as proof that Multi-AZ is absent.

No AWS credentials are required for this automatic behavior because it does
not call AWS APIs. Consequently, it cannot confirm whether CloudWatch log
export or Multi-AZ is enabled; those remain explicit external-evidence items.
See the AWS documentation for [RDS PostgreSQL logs](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.Concepts.PostgreSQL.html)
and [Multi-AZ DB instance deployments](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html).

One snapshot cannot prove trends or external operational controls. Backup
freshness, successful restore testing, long-term growth, sustained storage
latency, pooler saturation, and rare index usage require evidence from multiple
snapshots or external monitoring/backup systems. The report lists these as
external controls instead of treating them as passed.

## How ranking works

The four categories are an organizational model used by this tool; they are
not official PostgreSQL scoring terminology. Individual baselines primarily
come from PostgreSQL and Linux documentation, while the numeric weights and
deductions are this tool's transparent triage model.

1. Each category starts at its maximum: Reliability 30, Security 25,
   Resources 25, and Operations 20.
2. Each collected check becomes `pass`, `warn`, `fail`, `info`, or `unknown`.
3. `pass` and `info` normally deduct zero. Warnings generally deduct 1–5
   points; high-risk failures generally deduct 5–12 points.
4. Deductions are subtracted only from the finding's category and capped at
   that category's maximum.
5. The four remaining category scores are added to produce the score out of
   100 and converted to the A–F grade.

Examples of predefined deductions:

| Finding | Category | Deduction |
|---|---|---:|
| `fsync=off` | Reliability | 12 |
| Remote HBA `trust` rule | Security | 12 |
| `autovacuum=off` | Reliability | 10 |
| HBA syntax errors | Security | 10 |
| Data filesystem at least 90% used | Resources | 8 |
| Remote listener without PostgreSQL TLS | Security | 5 |
| Replication replay lag at least five minutes | Operations | 5 |
| Connection-pooler pressure without a pooler signal | Operations | 3 |
| Missing slow-query logging | Operations | 3 |

`unknown` does not deduct points because absence of evidence is not proof of a
failure. Instead it lowers **evidence confidence**, calculated as the percentage
of checks that could be evaluated. A high score with low confidence is
provisional and should not be compared directly with a fully observed server.

`--profile dedicated` applies stricter host-memory, overcommit, and swap
expectations for a machine primarily serving PostgreSQL. `--profile shared`
allows more headroom for co-resident services. `--require-pitr` adds an explicit
WAL-archiving requirement, but backup freshness and restore success still need
external proof. `--require-ha` deducts reliability points when the current
snapshot has no actively streaming primary/standby replication signal.

### High-availability interpretation

On a primary, the script uses `pg_stat_replication` to report connected,
streaming, synchronous, asynchronous, and non-streaming standbys. On a standby,
it uses `pg_stat_wal_receiver` and recovery state to verify that WAL is actively
being received. It also detects a configured `synchronous_standby_names` policy
with no currently eligible synchronous standby.

Use HA as a required scoring policy when appropriate:

```bash
python3 pg_health_rank.py assess prod.json --require-ha -o prod-report.html
```

A streaming replica is evidence of data movement, not proof of complete HA.
PostgreSQL statistics cannot prove safe automated promotion, fencing/split-brain
protection, quorum health, client reconnection/routing, or a recently tested
failover procedure. Those remain explicitly listed as external evidence.

### Linux baseline interpretation

The report cross-checks OS values with PostgreSQL where a concrete relationship
exists. Examples include `shared_memory_size_in_huge_pages` versus the Linux
HugeTLB pool, `max_files_per_process` versus the postmaster's open-file limit,
configured connections/workers versus the process limit, and current AIO use
versus `fs.aio-max-nr`.

CPU governor, I/O scheduler, read-ahead, NUMA, dirty-page, and swappiness values
do not have one correct value for every database host. Those checks are marked
as informational or low-penalty heuristics unless they show a direct capacity
failure. Validate them with the actual storage platform, hypervisor/cloud
guidance, workload latency goals, and benchmarks before changing the OS.

HTML, PDF, and Markdown assessment reports group both recommendations and all
findings under Reliability, Security, Resources, and Operations. OS checks are
normally grouped under Resources; process limits that could prevent PostgreSQL
from operating are grouped under Reliability.

Reports also separate **Database** evidence from **Operating system** evidence.
Each source has Reliability, Security, Resources, and Operations scorecards.
Selecting a scorecard in HTML jumps directly to the detailed findings and raw
evidence used for that score. A category displays `N/A` when no applicable check
was evaluated; missing OS evidence is never shown as a perfect score.

The report header includes an **At a glance** summary with current database
size, largest collected table, current connections versus `max_connections`,
and the streaming-replication signal. These are contextual facts and do not
change the score merely because a database or table is large.

Linux kernel checks run only when the collector itself is running on Linux. If
you run against PostgreSQL from macOS, the HTML report explicitly shows the
macOS collector platform and marks Linux-specific assessment unavailable. To
evaluate the real database OS, run the collector on the Linux database host.

## Requirements

- Python 3.9+
- `psql` in `PATH`
- Network/database access through ordinary libpq settings
- Linux for `/proc` and `/sys` host metrics (database-only collection works on
  other platforms)
- For `--hosttype remote-host`: `ssh` on the automation node, Python 3 on the
  database node, key-based non-interactive SSH, and an existing `known_hosts`
  entry. `--ssh-sudo` additionally requires non-interactive `sudo -n`.

No Python packages are required. Avoid putting a password in `--dsn`; use
`.pgpass`, `PGPASSFILE`, a service definition, or another libpq-supported secret
mechanism.

## Quick start

From an automation node such as `test1`, collect PostgreSQL through the DSN and
host evidence from database node `test2` over SSH:

```bash
python3 pg_health_rank.py run \
  --clustername test2 \
  --dsn "host=test2 dbname=postgres user=healthcheck" \
  --hosttype remote-host \
  --ssh-host test2 \
  --ssh-user percona \
  --ssh-sudo \
  --format html \
  --output test2-report.html \
  --snapshot-out test2-snapshot.json
```

When the script runs directly on database node `test2`:

```bash
python3 pg_health_rank.py run \
  --clustername test2 \
  --dsn "host=test2 dbname=postgres user=healthcheck" \
  --hosttype local \
  --format html \
  --output test2-report.html
```

Use `--no-os` with either mode for an intentional database-only report.

### Remote-host collection details

1. PostgreSQL queries run from the automation node using `--dsn`.
2. The script connects to `--ssh-user@--ssh-host` with `BatchMode=yes` and
   strict host-key checking.
3. It streams the same read-only Python collector to `python3 -`; it does not
   install or leave a helper file on the database node.
4. With `--ssh-sudo`, the helper runs through `sudo -n`. No password prompt is
   accepted. Failure is reported as missing OS evidence, while the database
   assessment still completes.
5. The helper reads Linux `/proc` and `/sys`, disk/filesystem metadata,
   PostgreSQL process limits, TLS certificate metadata, and PostgreSQL log-file
   metadata. It samples at most the newest 1 MiB/5,000 lines from each of the
   three newest log files, records counters only, and never returns raw lines.
6. If `logging_collector=off`, the report explains that logs may be in journald,
   a container runtime, or another platform collector.

Before running, verify access explicitly:

```bash
ssh -o BatchMode=yes percona@test2 true
ssh -o BatchMode=yes percona@test2 sudo -n true
```

`--ssh-sudo` grants the streamed helper the privileges available to that sudo
account. Use it only with a trusted automation node and trusted copy of this
script. A sudo rule permitting unrestricted `python3` is effectively root code
execution; prefer an already governed administrative account or deploy a
root-owned fixed helper if your security policy requires a narrow allowlist.

Or keep collection and assessment separate:

```bash
python3 pg_health_rank.py collect \
  --clustername "orders-prod-01" \
  --hosttype local \
  --dsn "host=localhost port=5432 dbname=postgres user=postgres" \
  -o prod.json
python3 pg_health_rank.py assess prod.json --profile dedicated -o prod-report.html
python3 pg_health_rank.py assess prod.json --profile dedicated \
  --format pdf -o prod-report.pdf
python3 pg_health_rank.py assess prod.json --format markdown -o prod-report.md
python3 pg_health_rank.py assess prod.json --format json -o prod-report.json
```

### HTML checklist and PDF

HTML is the default user-facing report. Every recommendation has a checkbox;
the page shows completion progress and saves checked items in that browser's
local storage. Use **Export progress** to download the checklist state.

Use **Print / Save PDF** inside the HTML report to preserve the currently
checked state in a printable document. Alternatively, generate an initial
unchecked PDF directly:

```bash
python3 pg_health_rank.py assess prod.json --format pdf -o prod-report.pdf
```

Direct PDF export uses Chrome, Chromium, or Microsoft Edge when available. It
can fall back to ReportLab when the optional PDF dependency is installed:

```bash
pip install '.[pdf]'
```

If neither backend is available, generate HTML and use the browser's print
dialog. PDF is a static snapshot; continue managing completion in HTML.

The collection file remains JSON because it is the raw, machine-readable
evidence used for reassessment, fleet ranking, and future growth comparison.
`--clustername` (also accepted as `--cluster-name`) and `--hosttype` are
mandatory for `collect` and `run`. The cluster name should be the server,
cluster, or managed-instance identifier you
want displayed as the report title. The value is stored in the snapshot, so
later `assess` commands do not need it; use `assess --clustername NAME` only to
override an old or incorrect value.

### Connection examples

`service=localhost` does **not** mean `host=localhost`. The `service` keyword
refers to a named entry in `~/.pg_service.conf` (or the file selected by
`PGSERVICEFILE`). If that entry does not exist, `psql` reports `definition of
service ... not found`.

For a PostgreSQL server listening locally on the standard port, use:

```bash
python3 pg_health_rank.py collect \
  --clustername "local-postgres" \
  --hosttype local \
  --dsn "host=localhost port=5432 dbname=postgres user=postgres" \
  -o prod.json
```

If libpq's local defaults and Unix socket authentication are already correct:

```bash
python3 pg_health_rank.py collect --clustername "local-postgres" \
  --hosttype local \
  --dsn "dbname=postgres" -o prod.json
```

A service name is valid only after defining it, for example:

```ini
# ~/.pg_service.conf
[production]
host=db.example.net
port=5432
dbname=postgres
user=healthcheck
sslmode=verify-full
```

Then this works:

```bash
python3 pg_health_rank.py collect --clustername "orders-prod-01" \
  --hosttype remote-host --ssh-host db.example.net --ssh-user percona --ssh-sudo \
  --dsn "service=production" -o prod.json
```

For password authentication, prefer `~/.pgpass` instead of putting a password
in the command or shell history:

```text
hostname:5432:database:username:password
```

On Unix-like systems, protect it with `chmod 600 ~/.pgpass`.

Rank several databases after collecting one snapshot on each host:

```bash
python3 pg_health_rank.py compare db-a.json db-b.json db-c.json \
  --profile dedicated --require-pitr -o fleet-ranking.md
```

The fleet table is sorted by score, then evidence confidence. Generate the
detailed `assess` report for each snapshot before making changes.

Compare table growth between two dates:

```bash
python3 pg_health_rank.py growth january.json february.json \
  --output table-growth.md
```

The growth report includes partitioning candidates for large, rapidly growing
non-partitioned tables. This is advisory: partitioning should solve a concrete
pruning, retention, loading, or maintenance problem—not merely table size.

Use `--profile shared` when the host is intentionally shared with other major
services. Use `--require-pitr` only when WAL archiving is part of the stated
recovery requirement. Run `python3 pg_health_rank.py --help` for all options.

To install an executable in an isolated environment:

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/pg-health-rank --help
```

## Database permissions

The collector continues when a query is not permitted and records the gap.
For useful results, the login needs `CONNECT` and visibility into the standard
statistics views. Reading `pg_hba_file_rules` and some settings may require a
superuser or an appropriate predefined monitoring role, depending on the
PostgreSQL version and local policy.

Do not grant superuser solely for this script. A practical pattern is to run the
assessment temporarily under an already-controlled DBA account or create a
narrowly governed monitoring account and accept any evidence it cannot read.
The script executes only `SELECT` statements and never calls reload, alters
settings, edits files, or installs extensions.

## Interpreting the output

- **Score** measures observed posture against this tool's documented baseline.
- **Confidence** is the share of checks for which evidence was available.
- **Fail** is a high-risk mismatch; **warn** needs review; **info** is an
  optional capability; **unknown** means collection was incomplete.
- A high score with low confidence is provisional. Review the collection
  limitations before comparing servers.

Linux values are read from the machine that runs the command. If PostgreSQL is
remote, use `--no-os`; do not accidentally score the client machine as though it
were the database host. Container memory limits are not yet resolved, so supply
host-side evidence from the actual PostgreSQL execution environment.

Single snapshots cannot prove backup freshness, restore-test success, growth
trends, sustained storage latency, or whether a rarely used index is truly
unneeded. The report labels such limits instead of inventing evidence. Feed
those controls from backup and historical monitoring systems in a future
time-series assessment.

## Baseline rationale

The hard durability and authentication checks follow current PostgreSQL
documentation. Memory recommendations are initial envelopes, not fixed rules:
PostgreSQL documents 25% of RAM as a reasonable dedicated-host starting point
for `shared_buffers` and says more than 40% is unlikely to help. PostgreSQL also
documents strict Linux overcommit (`vm.overcommit_memory=2`) as a way to reduce
OOM-killer risk and currently discourages forced Transparent Huge Pages because
of reported performance degradation.

Dirty-page and swappiness checks are deliberately low-penalty heuristics. Linux
kernel guidance says swappiness is a relative I/O-cost control and the optimum
is workload-dependent. Benchmark those settings against the actual storage
stack rather than copying a magic value.

Primary references:

- [PostgreSQL resource consumption](https://www.postgresql.org/docs/current/runtime-config-resource.html)
- [PostgreSQL kernel resources](https://www.postgresql.org/docs/current/kernel-resources.html)
- [PostgreSQL `pg_hba.conf`](https://www.postgresql.org/docs/current/auth-pg-hba-conf.html)
- [PostgreSQL monitoring statistics](https://www.postgresql.org/docs/current/monitoring-stats.html)
- [Linux VM sysctls](https://docs.kernel.org/admin-guide/sysctl/vm.html)

## Safe rollout

1. Run `collect` and retain the raw snapshot as audit evidence.
2. Review unknowns and collection warnings before comparing scores.
3. Validate each recommendation against workload and recovery objectives.
4. Change one class of settings at a time through normal change management.
5. Benchmark, monitor, and keep a tested rollback plan. This tool intentionally
   does not apply changes.

