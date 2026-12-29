#!/usr/bin/env python3
"""Read-only PostgreSQL/Linux health collector and evidence-based scorer.

The tool deliberately never executes SQL that changes database state and never
writes operating-system configuration.  It can collect through `psql`, or score
a previously collected JSON snapshot.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import html as html_lib
import json
import os
import platform
import re
import resource
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple


VERSION = "0.8.0"
BASELINE_AS_OF = "2026-12-28"
SUPPORTED_MAJORS = {15, 16, 17, 18, 19}
CATEGORY_WEIGHTS = {"reliability": 30, "security": 25, "resources": 25, "operations": 20}
SCOPE_LABELS = {"database": "Database", "os": "Operating system"}
OS_FINDING_IDS = {
    "os_collection", "tls_expiry", "disk_space", "memory_pressure", "swap_usage", "oom_kills",
    "load_average", "data_filesystem", "overcommit", "dirty_ratio", "thp", "swappiness",
    "explicit_huge_pages", "sysv_shared_memory", "open_file_limit", "process_limit",
    "system_file_limit", "socket_backlog", "aio_capacity", "numa_zone_reclaim", "cpu_governor",
    "storage_scheduler", "kernel_semaphores",
}
DOCS = {
    "memory": "https://www.postgresql.org/docs/current/runtime-config-resource.html",
    "kernel": "https://www.postgresql.org/docs/current/kernel-resources.html",
    "hba": "https://www.postgresql.org/docs/current/auth-pg-hba-conf.html",
    "logging": "https://www.postgresql.org/docs/current/runtime-config-logging.html",
    "autovacuum": "https://www.postgresql.org/docs/current/runtime-config-vacuum.html",
    "monitoring": "https://www.postgresql.org/docs/current/monitoring-stats.html",
    "kernel_vm": "https://docs.kernel.org/admin-guide/sysctl/vm.html",
    "versioning": "https://www.postgresql.org/support/versioning/",
    "replication": "https://www.postgresql.org/docs/current/monitoring-stats.html#MONITORING-PG-STAT-REPLICATION-VIEW",
    "block_scheduler": "https://docs.kernel.org/block/switching-sched.html",
    "cpu_scaling": "https://docs.kernel.org/admin-guide/pm/cpufreq.html",
}
AWS_RDS_LOGS = "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_LogAccess.Concepts.PostgreSQL.html"
AWS_RDS_MULTIAZ = "https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.MultiAZSingleStandby.html"


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _read(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, PermissionError):
        return None


def _int(value: Any, default: Optional[int] = None) -> Optional[int]:
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return default


def _float(value: Any, default: Optional[float] = None) -> Optional[float]:
    try:
        return float(str(value))
    except (TypeError, ValueError):
        return default


def _bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if value is None:
        return None
    value = str(value).lower()
    if value in {"on", "true", "yes", "1", "t"}:
        return True
    if value in {"off", "false", "no", "0", "f"}:
        return False
    return None


def setting_bytes(item: Optional[Dict[str, Any]]) -> Optional[int]:
    """Convert pg_settings' numeric setting and unit to bytes."""
    if not item:
        return None
    value = _float(item.get("setting"))
    if value is None:
        return None
    unit = item.get("unit") or ""
    factors = {"B": 1, "kB": 1024, "MB": 1024**2, "GB": 1024**3, "TB": 1024**4, "8kB": 8192}
    return int(value * factors.get(unit, 1))


def human_bytes(value: Optional[float]) -> str:
    if value is None:
        return "unknown"
    size = float(value)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if abs(size) < 1024 or unit == "TiB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TiB"


def environment_name(server: Dict[str, Any]) -> str:
    return str(server.get("environment") or "standard_postgresql")


def environment_label(server: Dict[str, Any]) -> str:
    return {
        "amazon_rds_postgresql": "Amazon RDS for PostgreSQL",
        "amazon_aurora_postgresql": "Amazon Aurora PostgreSQL",
        "standard_postgresql": "Standard PostgreSQL",
    }.get(environment_name(server), environment_name(server).replace("_", " ").title())


def is_amazon_managed(server: Dict[str, Any]) -> bool:
    return environment_name(server) in {"amazon_rds_postgresql", "amazon_aurora_postgresql"}


def cluster_name(snapshot: Dict[str, Any]) -> str:
    server = (snapshot.get("postgres") or {}).get("server") or {}
    return str(snapshot.get("cluster_name") or server.get("database") or "PostgreSQL")


def report_facts(snapshot: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """Return compact, non-scoring facts for report headers."""
    pg = snapshot.get("postgres") or {}
    osdata = snapshot.get("os") or {}
    server = pg.get("server") or {}
    metrics = pg.get("metrics") or {}
    settings = pg.get("settings") or {}
    activity = metrics.get("activity") or {}
    replication = metrics.get("replication") or {}
    tables = metrics.get("table_sizes") or []
    largest = max(tables, key=lambda row: _int(row.get("total_bytes"), 0) or 0, default=None)
    largest_name = "Not collected"
    largest_detail = "Run a new snapshot"
    if largest:
        largest_name = f"{largest.get('schema_name', '?')}.{largest.get('table_name', '?')}"
        largest_detail = human_bytes(_float(largest.get("total_bytes")))
    total_connections = _int(activity.get("total"))
    max_connections = _int((settings.get("max_connections") or {}).get("setting"))
    connection_value = "Not collected" if total_connections is None else str(total_connections)
    connection_detail = "Current sessions" if max_connections is None else f"of {max_connections} configured"
    memory = osdata.get("memory") or {}
    host_memory = _int(memory.get("MemTotal"))
    memory_value = human_bytes(host_memory) if host_memory is not None else "Not collected"
    memory_detail = "Host total memory" if host_memory is not None else "Requires database-host OS evidence"
    cpu_count = _int(osdata.get("cpu_count"))
    cpu_value = str(cpu_count) if cpu_count is not None else "Not collected"
    cpu_detail = "Logical CPUs visible to the host collector" if cpu_count is not None else "Requires database-host OS evidence"
    shared_buffers = setting_bytes(settings.get("shared_buffers"))
    shared_value = human_bytes(shared_buffers) if shared_buffers is not None else "Not collected"
    if shared_buffers is not None and host_memory:
        shared_detail = f"{shared_buffers / host_memory:.1%} of host memory"
    else:
        shared_detail = "PostgreSQL shared buffer allocation"
    if is_amazon_managed(server):
        ha_value = "AWS-managed"
        ha_detail = "Verify Multi-AZ in RDS console/API"
    elif server.get("in_recovery"):
        streaming = _int(replication.get("streaming_wal_receivers"), 0) or 0
        ha_value = f"{streaming} receiver" + ("s" if streaming != 1 else "")
        ha_detail = "Streaming standby signal"
    else:
        streaming = _int(replication.get("streaming_standbys"), 0) or 0
        ha_value = f"{streaming} standby" + ("s" if streaming != 1 else "")
        ha_detail = "Streaming replication signal"
    return [
        ("Database size", human_bytes(_float(server.get("database_size_bytes"))), "Current database on disk"),
        ("Host memory", memory_value, memory_detail),
        ("CPU", cpu_value, cpu_detail),
        ("shared_buffers", shared_value, shared_detail),
        ("Largest table", largest_name, largest_detail),
        ("Connections", connection_value, connection_detail),
        ("Replication", ha_value, ha_detail),
    ]


def psql_json(dsn: str, sql: str, timeout: int) -> Any:
    cmd = ["psql", "-X", "-A", "-t", "-v", "ON_ERROR_STOP=1"]
    if dsn:
        cmd.extend(["--dbname", dsn])
    cmd.extend(["--command", sql])
    env = dict(os.environ)
    env.setdefault("PGAPPNAME", "pg-health-rank")
    proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout, env=env, check=False)
    if proc.returncode:
        message = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "psql failed"
        raise RuntimeError(message)
    raw = proc.stdout.strip()
    return json.loads(raw) if raw else None


def _json_rows(select_sql: str) -> str:
    return "SELECT COALESCE(json_agg(row_to_json(q)), '[]'::json) FROM (" + select_sql + ") q;"


def collect_postgres(dsn: str, timeout: int = 15) -> Dict[str, Any]:
    warnings: List[str] = []

    def run(name: str, sql: str, default: Any) -> Any:
        try:
            return psql_json(dsn, sql, timeout)
        except (RuntimeError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
            warnings.append(f"{name}: {exc}")
            return default

    server = run(
        "server identity",
        "SELECT row_to_json(q) FROM (SELECT current_database() AS database, current_user AS assessed_as, "
        "current_setting('server_version') AS server_version, current_setting('server_version_num')::int AS server_version_num, "
        "version() AS version_string, pg_is_in_recovery() AS in_recovery, "
        "EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rds_superuser') AS aws_rds_role_present, "
        "EXISTS (SELECT 1 FROM pg_settings WHERE name LIKE 'rds.%') AS aws_rds_settings_present, "
        "EXISTS (SELECT 1 FROM pg_proc WHERE proname='aurora_version') AS aws_aurora_signal, "
        "current_setting('data_directory', true) AS data_directory, "
        "current_setting('hba_file', true) AS hba_file, pg_database_size(current_database())::bigint AS database_size_bytes, "
        "inet_server_addr()::text AS server_address, "
        "inet_server_port() AS server_port, pg_postmaster_start_time() AS postmaster_started_at) q;",
        {},
    )
    settings_rows = run(
        "settings",
        _json_rows("SELECT name, setting, unit, vartype, context, source, boot_val, reset_val, pending_restart FROM pg_settings ORDER BY name"),
        [],
    )
    settings = {row["name"]: row for row in settings_rows if row.get("name")}
    if not server or not settings:
        detail = "; ".join(warnings[:2]) or "server identity/settings were empty"
        raise RuntimeError(f"could not collect required PostgreSQL evidence: {detail}")
    aws_signal = bool(server.get("aws_rds_role_present") or server.get("aws_rds_settings_present"))
    if aws_signal:
        server["environment"] = "amazon_aurora_postgresql" if server.get("aws_aurora_signal") else "amazon_rds_postgresql"
        server["environment_label"] = environment_label(server)
    else:
        server["environment"] = "standard_postgresql"
        server["environment_label"] = environment_label(server)
    hba = run(
        "pg_hba_file_rules (requires superuser or pg_read_all_settings on supported versions)",
        _json_rows("SELECT rule_number, file_name, line_number, type, database, user_name, address, netmask, auth_method, options, error FROM pg_hba_file_rules ORDER BY rule_number NULLS LAST, line_number"),
        None,
    )
    config_errors = run(
        "configuration file validation",
        _json_rows("SELECT sourcefile, sourceline, name, setting, applied, error FROM pg_file_settings WHERE error IS NOT NULL OR NOT applied ORDER BY seqno"),
        None,
    )
    database_stats = run(
        "database statistics",
        "SELECT row_to_json(q) FROM (SELECT sum(xact_commit)::bigint AS xact_commit, sum(xact_rollback)::bigint AS xact_rollback, "
        "sum(blks_read)::bigint AS blks_read, sum(blks_hit)::bigint AS blks_hit, sum(temp_files)::bigint AS temp_files, "
        "sum(temp_bytes)::bigint AS temp_bytes, sum(deadlocks)::bigint AS deadlocks, sum(conflicts)::bigint AS conflicts, "
        "min(stats_reset) AS oldest_stats_reset FROM pg_stat_database WHERE datname IS NOT NULL) q;",
        {},
    )
    activity = run(
        "connection activity",
        "SELECT row_to_json(q) FROM (SELECT count(*)::int AS total, count(*) FILTER (WHERE state='active')::int AS active, "
        "count(*) FILTER (WHERE state='idle')::int AS idle, "
        "count(*) FILTER (WHERE state='idle in transaction')::int AS idle_in_transaction, "
        "count(*) FILTER (WHERE wait_event_type='Lock')::int AS waiting_on_lock, "
        "count(*) FILTER (WHERE cardinality(pg_blocking_pids(pid)) > 0)::int AS blocked_sessions, "
        "max(EXTRACT(epoch FROM (clock_timestamp()-xact_start))) FILTER (WHERE xact_start IS NOT NULL) AS oldest_transaction_seconds, "
        "max(EXTRACT(epoch FROM (clock_timestamp()-query_start))) FILTER (WHERE state='active' AND query_start IS NOT NULL) AS oldest_active_query_seconds "
        "FROM pg_stat_activity) q;",
        {},
    )
    connection_profile = run(
        "connection profile",
        "SELECT row_to_json(q) FROM (SELECT "
        "count(*) FILTER (WHERE backend_type='client backend')::int AS client_backends, "
        "count(*) FILTER (WHERE backend_type='client backend' AND state='idle')::int AS idle_client_backends, "
        "count(DISTINCT client_addr) FILTER (WHERE backend_type='client backend')::int AS distinct_client_addresses, "
        "bool_or(lower(coalesce(application_name,'')) ~ '(pgbouncer|pgpool|odyssey|rds proxy|cloud sql proxy)') FILTER (WHERE backend_type='client backend') AS pooler_signal_detected "
        "FROM pg_stat_activity) q;",
        {},
    )
    replication = run(
        "replication and slots",
        "SELECT row_to_json(q) FROM (SELECT (SELECT count(*) FROM pg_stat_replication)::int AS connected_standbys, "
        "(SELECT count(*) FROM pg_stat_replication WHERE state='streaming')::int AS streaming_standbys, "
        "(SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND sync_state IN ('sync','quorum'))::int AS synchronous_standbys, "
        "(SELECT count(*) FROM pg_stat_replication WHERE state='streaming' AND sync_state='async')::int AS asynchronous_standbys, "
        "(SELECT count(*) FROM pg_replication_slots)::int AS slots, "
        "(SELECT count(*) FROM pg_replication_slots WHERE NOT active)::int AS inactive_slots, "
        "(SELECT COALESCE(max(pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)),0) FROM pg_replication_slots WHERE restart_lsn IS NOT NULL) AS max_retained_wal_bytes, "
        "(SELECT max(EXTRACT(epoch FROM write_lag)) FROM pg_stat_replication) AS max_write_lag_seconds, "
        "(SELECT max(EXTRACT(epoch FROM flush_lag)) FROM pg_stat_replication) AS max_flush_lag_seconds, "
        "(SELECT max(EXTRACT(epoch FROM replay_lag)) FROM pg_stat_replication) AS max_replay_lag_seconds, "
        "(SELECT count(*) FROM pg_stat_replication WHERE state <> 'streaming')::int AS non_streaming_standbys, "
        "(SELECT count(*) FROM pg_stat_wal_receiver)::int AS wal_receivers, "
        "(SELECT count(*) FROM pg_stat_wal_receiver WHERE status='streaming')::int AS streaming_wal_receivers, "
        "(SELECT max(EXTRACT(epoch FROM (clock_timestamp()-last_msg_receipt_time))) FROM pg_stat_wal_receiver) AS wal_receiver_message_age_seconds, "
        "CASE WHEN pg_is_in_recovery() THEN EXTRACT(epoch FROM (clock_timestamp()-pg_last_xact_replay_timestamp())) ELSE NULL END AS standby_replay_idle_seconds, "
        "CASE WHEN pg_is_in_recovery() THEN pg_is_wal_replay_paused() ELSE false END AS wal_replay_paused) q;",
        {},
    )
    replication_peers = run(
        "streaming replication peers",
        _json_rows(
            "SELECT application_name, client_addr::text, state, sync_state, "
            "EXTRACT(epoch FROM write_lag) AS write_lag_seconds, EXTRACT(epoch FROM flush_lag) AS flush_lag_seconds, "
            "EXTRACT(epoch FROM replay_lag) AS replay_lag_seconds, "
            "pg_wal_lsn_diff(sent_lsn, replay_lsn) AS replay_byte_gap, reply_time "
            "FROM pg_stat_replication ORDER BY application_name, client_addr"
        ),
        [],
    )
    archiver = run(
        "archiver statistics",
        "SELECT row_to_json(q) FROM (SELECT archived_count, failed_count, last_archived_time, last_failed_time, stats_reset FROM pg_stat_archiver) q;",
        {},
    )
    risk = run(
        "catalog risk checks",
        "SELECT row_to_json(q) FROM (SELECT "
        "(SELECT datname FROM pg_database ORDER BY age(datfrozenxid) DESC LIMIT 1) AS oldest_database, "
        "(SELECT max(age(datfrozenxid)) FROM pg_database)::bigint AS max_database_xid_age, "
        "(SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
        " WHERE c.relkind IN ('r','m') AND c.relfrozenxid <> '0'::xid ORDER BY age(c.relfrozenxid) DESC LIMIT 1) AS oldest_table_current_database, "
        "(SELECT max(age(c.relfrozenxid)) FROM pg_class c WHERE c.relkind IN ('r','m') AND c.relfrozenxid <> '0'::xid)::bigint AS max_table_xid_age_current_database, "
        "(SELECT count(*) FROM pg_index WHERE NOT indisvalid)::int AS invalid_indexes, "
        "(SELECT array_agg(indexrelid::regclass::text ORDER BY indexrelid::regclass::text) FROM pg_index WHERE NOT indisvalid) AS invalid_index_names, "
        "(SELECT count(*) FROM pg_prepared_xacts)::int AS prepared_transactions, "
        "(SELECT array_agg(gid ORDER BY gid) FROM pg_prepared_xacts) AS prepared_transaction_gids, "
        "(SELECT count(*) FROM pg_roles WHERE rolsuper AND rolcanlogin)::int AS login_superusers, "
        "(SELECT array_agg(rolname ORDER BY rolname) FROM pg_roles WHERE rolsuper AND rolcanlogin) AS login_superuser_names) q;",
        {},
    )
    extensions = run("extensions", _json_rows("SELECT extname, extversion FROM pg_extension ORDER BY extname"), [])
    checksum = run(
        "data checksum state",
        "SELECT row_to_json(q) FROM (SELECT CASE WHEN checksum_version > 0 THEN true ELSE false END AS data_checksums, checksum_version FROM pg_control_system()) q;",
        {},
    )
    table_health = run(
        "table health statistics",
        "SELECT row_to_json(q) FROM (SELECT count(*)::int AS user_tables, "
        "count(*) FILTER (WHERE n_live_tup >= 10000 AND n_dead_tup > greatest(n_live_tup * 0.20, 10000))::int AS high_dead_tuple_tables, "
        "count(*) FILTER (WHERE n_live_tup >= 10000 AND n_mod_since_analyze > greatest(n_live_tup * 0.20, 10000))::int AS stale_analyze_tables, "
        "count(*) FILTER (WHERE pg_total_relation_size(relid) >= 1073741824 AND seq_scan > greatest(idx_scan, 100))::int AS large_seq_scan_tables, "
        "max(CASE WHEN n_live_tup+n_dead_tup > 0 THEN n_dead_tup::numeric/(n_live_tup+n_dead_tup) END) AS max_dead_tuple_ratio "
        "FROM pg_stat_user_tables) q;",
        {},
    )
    table_sizes = run(
        "table size snapshot",
        _json_rows(
            "SELECT n.nspname AS schema_name, c.relname AS table_name, c.oid::bigint AS relid, c.relkind, c.relispartition AS is_partition, "
            "pn.nspname AS parent_schema, pc.relname AS parent_table, "
            "pg_total_relation_size(c.oid)::bigint AS total_bytes, pg_relation_size(c.oid)::bigint AS table_bytes, "
            "pg_indexes_size(c.oid)::bigint AS index_bytes, "
            "greatest(pg_total_relation_size(c.oid)-pg_relation_size(c.oid)-pg_indexes_size(c.oid),0)::bigint AS auxiliary_bytes, "
            "coalesce(s.n_live_tup,0)::bigint AS estimated_live_rows, coalesce(s.n_dead_tup,0)::bigint AS estimated_dead_rows, "
            "coalesce(s.seq_scan,0)::bigint AS seq_scan, coalesce(s.idx_scan,0)::bigint AS idx_scan, "
            "(coalesce(s.n_tup_ins,0)+coalesce(s.n_tup_upd,0)+coalesce(s.n_tup_del,0))::bigint AS tuples_changed, "
            "s.last_vacuum, s.last_autovacuum, s.last_analyze, s.last_autoanalyze "
            "FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
            "LEFT JOIN pg_stat_user_tables s ON s.relid=c.oid "
            "LEFT JOIN pg_inherits inh ON inh.inhrelid=c.oid "
            "LEFT JOIN pg_class pc ON pc.oid=inh.inhparent LEFT JOIN pg_namespace pn ON pn.oid=pc.relnamespace "
            "WHERE c.relkind IN ('r','p') AND n.nspname NOT IN ('pg_catalog','information_schema') "
            "ORDER BY pg_total_relation_size(c.oid) DESC, n.nspname, c.relname"
        ),
        [],
    )
    index_health = run(
        "index health statistics",
        "SELECT row_to_json(q) FROM (SELECT "
        "(SELECT count(*) FROM pg_stat_user_indexes s JOIN pg_index i ON i.indexrelid=s.indexrelid "
        " WHERE s.idx_scan=0 AND pg_relation_size(s.indexrelid)>=104857600 AND NOT i.indisunique)::int AS unused_large_indexes, "
        "(SELECT count(*) FROM (SELECT indrelid, indkey, indclass, indcollation, indoption, indexprs, indpred, count(*) "
        " FROM pg_index WHERE indisvalid GROUP BY indrelid, indkey, indclass, indcollation, indoption, indexprs::text, indpred::text HAVING count(*)>1) d)::int AS duplicate_index_groups) q;",
        {},
    )
    version_num = _int(server.get("server_version_num"), 0) or 0
    if version_num >= 170000:
        checkpoint_sql = (
            "SELECT row_to_json(q) FROM (SELECT c.num_timed AS checkpoints_timed, c.num_requested AS checkpoints_requested, "
            "c.write_time AS checkpoint_write_time_ms, c.sync_time AS checkpoint_sync_time_ms, c.stats_reset, "
            "b.buffers_clean, b.maxwritten_clean, NULL::bigint AS buffers_backend_fsync FROM pg_stat_checkpointer c CROSS JOIN pg_stat_bgwriter b) q;"
        )
    else:
        checkpoint_sql = (
            "SELECT row_to_json(q) FROM (SELECT checkpoints_timed, checkpoints_req AS checkpoints_requested, "
            "checkpoint_write_time AS checkpoint_write_time_ms, checkpoint_sync_time AS checkpoint_sync_time_ms, "
            "buffers_clean, maxwritten_clean, buffers_backend_fsync, stats_reset FROM pg_stat_bgwriter) q;"
        )
    checkpoint = run("checkpoint statistics", checkpoint_sql, {})
    return {
        "server": server,
        "settings": settings,
        "hba_rules": hba,
        "config_issues": config_errors,
        "metrics": {
            "database": database_stats,
            "activity": activity,
            "connection_profile": connection_profile,
            "replication": replication,
            "replication_peers": replication_peers,
            "archiver": archiver,
            "risk": risk,
            "checksum": checksum,
            "extensions": extensions,
            "table_health": table_health,
            "table_sizes": table_sizes,
            "index_health": index_health,
            "checkpoint": checkpoint,
        },
        "collection_warnings": warnings,
    }


SYSCTLS = {
    "vm.dirty_background_bytes": "/proc/sys/vm/dirty_background_bytes",
    "vm.dirty_background_ratio": "/proc/sys/vm/dirty_background_ratio",
    "vm.dirty_bytes": "/proc/sys/vm/dirty_bytes",
    "vm.dirty_ratio": "/proc/sys/vm/dirty_ratio",
    "vm.overcommit_memory": "/proc/sys/vm/overcommit_memory",
    "vm.overcommit_ratio": "/proc/sys/vm/overcommit_ratio",
    "vm.overcommit_kbytes": "/proc/sys/vm/overcommit_kbytes",
    "vm.swappiness": "/proc/sys/vm/swappiness",
    "vm.zone_reclaim_mode": "/proc/sys/vm/zone_reclaim_mode",
    "vm.nr_hugepages": "/proc/sys/vm/nr_hugepages",
    "vm.nr_overcommit_hugepages": "/proc/sys/vm/nr_overcommit_hugepages",
    "vm.hugetlb_shm_group": "/proc/sys/vm/hugetlb_shm_group",
    "kernel.shmmax": "/proc/sys/kernel/shmmax",
    "kernel.shmall": "/proc/sys/kernel/shmall",
    "kernel.sem": "/proc/sys/kernel/sem",
    "fs.file-max": "/proc/sys/fs/file-max",
    "fs.aio-max-nr": "/proc/sys/fs/aio-max-nr",
    "fs.aio-nr": "/proc/sys/fs/aio-nr",
    "net.core.somaxconn": "/proc/sys/net/core/somaxconn",
}


def _parse_meminfo() -> Dict[str, int]:
    result: Dict[str, int] = {}
    raw = _read("/proc/meminfo")
    if not raw:
        return result
    for line in raw.splitlines():
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        parts = value.strip().split()
        if parts and parts[0].isdigit():
            multiplier = 1024 if len(parts) > 1 and parts[1].lower() == "kb" else 1
            result[key] = int(parts[0]) * multiplier
    return result


def _os_release() -> Dict[str, str]:
    result: Dict[str, str] = {}
    raw = _read("/etc/os-release")
    if raw:
        for line in raw.splitlines():
            if "=" in line and not line.startswith("#"):
                key, value = line.split("=", 1)
                result[key] = value.strip().strip('"')
    return result


def _disk(path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path or not Path(path).exists():
        return None
    try:
        usage = shutil.disk_usage(path)
        return {"path": path, "total_bytes": usage.total, "used_bytes": usage.used, "free_bytes": usage.free, "used_percent": round(100 * usage.used / usage.total, 2)}
    except OSError:
        return None


def _filesystem(path: Optional[str]) -> Optional[Dict[str, Any]]:
    """Return the longest matching Linux mount and its options."""
    raw = _read("/proc/self/mountinfo")
    if not raw or not path:
        return None
    resolved = str(Path(path).resolve())
    matches: List[Dict[str, Any]] = []
    for line in raw.splitlines():
        parts = line.split()
        if "-" not in parts or len(parts) < 10:
            continue
        separator = parts.index("-")
        mountpoint = parts[4].replace("\\040", " ")
        if resolved == mountpoint or resolved.startswith(mountpoint.rstrip("/") + "/"):
            matches.append({
                "mountpoint": mountpoint,
                "mount_options": parts[5].split(","),
                "filesystem": parts[separator + 1],
                "source": parts[separator + 2],
                "super_options": parts[separator + 3].split(","),
            })
    return max(matches, key=lambda item: len(item["mountpoint"])) if matches else None


def _key_value_file(path: str) -> Dict[str, int]:
    result: Dict[str, int] = {}
    raw = _read(path)
    if not raw:
        return result
    for line in raw.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].lstrip("-").isdigit():
            result[parts[0]] = int(parts[1])
    return result


def _certificate(data_dir: Optional[str], settings: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ssl_setting = settings.get("ssl") or {}
    if not _bool(ssl_setting.get("setting")):
        return None
    cert_setting = settings.get("ssl_cert_file") or {}
    cert_name = cert_setting.get("setting")
    if not cert_name:
        return {"error": "ssl_cert_file was not collected"}
    cert_path = Path(str(cert_name))
    if not cert_path.is_absolute() and data_dir:
        cert_path = Path(data_dir) / cert_path
    if not cert_path.exists():
        return {"path": str(cert_path), "error": "certificate is not readable on the collector host"}
    openssl = shutil.which("openssl")
    if not openssl:
        return {"path": str(cert_path), "error": "openssl is unavailable"}
    proc = subprocess.run([openssl, "x509", "-in", str(cert_path), "-noout", "-enddate", "-subject", "-issuer"], text=True, capture_output=True, timeout=5, check=False)
    if proc.returncode:
        return {"path": str(cert_path), "error": proc.stderr.strip() or "openssl failed"}
    result: Dict[str, Any] = {"path": str(cert_path)}
    for line in proc.stdout.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            result[key.strip()] = value.strip()
    not_after = result.get("notAfter")
    if not_after:
        try:
            expires = dt.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=dt.timezone.utc)
            result["expires_at"] = expires.isoformat()
            result["days_remaining"] = int((expires - dt.datetime.now(dt.timezone.utc)).total_seconds() // 86400)
        except ValueError:
            result["error"] = "could not parse certificate expiration"
    return result


def _postgres_process(data_dir: Optional[str]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    if not data_dir:
        return result
    pid_text = _read(str(Path(data_dir) / "postmaster.pid"))
    if not pid_text:
        return result
    pid = pid_text.splitlines()[0].strip()
    if not pid.isdigit():
        return result
    result["pid"] = int(pid)
    limits_raw = _read(f"/proc/{pid}/limits")
    result["limits"] = limits_raw
    parsed_limits: Dict[str, Dict[str, Any]] = {}
    for name in ("Max open files", "Max processes", "Max locked memory"):
        line = next((value for value in (limits_raw or "").splitlines() if value.startswith(name)), None)
        if line:
            fields = line[len(name):].split()
            if len(fields) >= 2:
                parsed_limits[name] = {
                    "soft": None if fields[0] == "unlimited" else _int(fields[0]),
                    "hard": None if fields[1] == "unlimited" else _int(fields[1]),
                    "unlimited_soft": fields[0] == "unlimited",
                    "unlimited_hard": fields[1] == "unlimited",
                }
    result["parsed_limits"] = parsed_limits
    result["oom_score_adj"] = _int(_read(f"/proc/{pid}/oom_score_adj"))
    return result


def _cpu_governors() -> List[str]:
    governors = set()
    for path in Path("/sys/devices/system/cpu").glob("cpu[0-9]*/cpufreq/scaling_governor"):
        value = _read(str(path))
        if value:
            governors.add(value)
    return sorted(governors)


def _storage_queue(filesystem: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not filesystem:
        return None
    source = filesystem.get("source")
    if not source or not str(source).startswith("/dev/"):
        return None
    queue_path: Optional[Path] = None
    try:
        stat = os.stat(str(source))
        device_link = Path(f"/sys/dev/block/{os.major(stat.st_rdev)}:{os.minor(stat.st_rdev)}")
        resolved = device_link.resolve()
        for candidate in (resolved / "queue", resolved.parent / "queue"):
            if candidate.exists():
                queue_path = candidate
                break
    except OSError:
        return None
    if queue_path is None:
        return None
    raw_scheduler = _read(str(queue_path / "scheduler"))
    selected = None
    if raw_scheduler:
        selected = next((part.strip("[]") for part in raw_scheduler.split() if part.startswith("[")), None)
    return {
        "source": source,
        "scheduler": selected,
        "available_schedulers": raw_scheduler,
        "rotational": _int(_read(str(queue_path / "rotational"))),
        "read_ahead_kb": _int(_read(str(queue_path / "read_ahead_kb"))),
        "nr_requests": _int(_read(str(queue_path / "nr_requests"))),
    }


def _postgres_log_summary(data_dir: Optional[str], settings: Dict[str, Any]) -> Dict[str, Any]:
    """Collect bounded log metadata and counters without returning raw log text."""
    def value(name: str) -> Optional[str]:
        raw = (settings.get(name) or {}).get("setting")
        return None if raw is None else str(raw)

    result: Dict[str, Any] = {
        "logging_collector": value("logging_collector"),
        "log_destination": value("log_destination"),
        "log_directory_setting": value("log_directory"),
        "log_filename": value("log_filename"),
        "raw_lines_included": False,
    }
    if _bool(value("logging_collector")) is False:
        result.update({"readable": False, "reason": "logging_collector is off; logs may be handled by systemd, a container runtime, or another platform collector"})
        return result
    directory_setting = value("log_directory")
    if not directory_setting:
        result.update({"readable": False, "reason": "log_directory was not collected"})
        return result
    directory = Path(directory_setting)
    if not directory.is_absolute():
        if not data_dir:
            result.update({"readable": False, "reason": "relative log_directory cannot be resolved without data_directory"})
            return result
        directory = Path(data_dir) / directory
    result["resolved_directory"] = str(directory)
    try:
        files = [path for path in directory.iterdir() if path.is_file()]
        files.sort(key=lambda path: path.stat().st_mtime, reverse=True)
    except OSError as exc:
        result.update({"readable": False, "reason": f"log directory is not readable: {exc}"})
        return result
    latest = files[:10]
    result["latest_files"] = [
        {"name": path.name, "size_bytes": path.stat().st_size, "modified_at": dt.datetime.fromtimestamp(path.stat().st_mtime, dt.timezone.utc).isoformat()}
        for path in latest
    ]
    counters = {"error": 0, "fatal": 0, "panic": 0, "deadlock": 0, "authentication_failure": 0, "slow_statement": 0}
    sampled_lines = 0
    for path in latest[:3]:
        try:
            with path.open("rb") as handle:
                size = path.stat().st_size
                handle.seek(max(0, size - 1024 * 1024))
                text = handle.read(1024 * 1024).decode("utf-8", errors="replace")
        except OSError:
            continue
        lines = text.splitlines()[-5000:]
        sampled_lines += len(lines)
        for line in lines:
            upper = line.upper()
            if "ERROR:" in upper:
                counters["error"] += 1
            if "FATAL:" in upper:
                counters["fatal"] += 1
            if "PANIC:" in upper:
                counters["panic"] += 1
            if "DEADLOCK DETECTED" in upper:
                counters["deadlock"] += 1
            if "PASSWORD AUTHENTICATION FAILED" in upper:
                counters["authentication_failure"] += 1
            duration = re.search(r"duration:\s*([0-9.]+)\s*ms", line, re.IGNORECASE)
            if duration and float(duration.group(1)) >= 1000:
                counters["slow_statement"] += 1
    result.update({"readable": True, "sampled_lines": sampled_lines, "sampled_files": min(3, len(latest)), "counters": counters})
    return result


def collect_os(data_dir: Optional[str] = None, settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    mem = _parse_meminfo()
    sysctls = {name: _read(path) for name, path in SYSCTLS.items()}
    sysctls = {name: value for name, value in sysctls.items() if value is not None}
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        nofile = {"soft": soft, "hard": hard}
    except (ValueError, OSError):
        nofile = None
    loadavg = _read("/proc/loadavg")
    uptime = _read("/proc/uptime")
    thp_enabled = _read("/sys/kernel/mm/transparent_hugepage/enabled")
    thp_defrag = _read("/sys/kernel/mm/transparent_hugepage/defrag")
    data_filesystem = _filesystem(data_dir)
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (ValueError, OSError):
        page_size = None
    return {
        "hostname": socket.gethostname(),
        "platform": platform.system(),
        "platform_release": platform.release(),
        "architecture": platform.machine(),
        "os_release": _os_release(),
        "cpu_count": os.cpu_count(),
        "cpu_governors": _cpu_governors(),
        "numa_node_count": len(list(Path("/sys/devices/system/node").glob("node[0-9]*"))),
        "page_size_bytes": page_size,
        "memory": mem,
        "loadavg_raw": loadavg,
        "uptime_seconds": _float(uptime.split()[0]) if uptime else None,
        "sysctl": sysctls,
        "transparent_hugepage": {"enabled": thp_enabled, "defrag": thp_defrag},
        "pressure": {
            "cpu": _read("/proc/pressure/cpu"),
            "memory": _read("/proc/pressure/memory"),
            "io": _read("/proc/pressure/io"),
        },
        "vmstat": _key_value_file("/proc/vmstat"),
        "collector_nofile_limit": nofile,
        "postgres_process": _postgres_process(data_dir),
        "data_disk": _disk(data_dir),
        "data_filesystem": data_filesystem,
        "storage_queue": _storage_queue(data_filesystem),
        "tls_certificate": _certificate(data_dir, settings or {}),
        "postgres_logs": _postgres_log_summary(data_dir, settings or {}),
        "note": "OS metrics describe the machine running this command. For a remote database, run collection on the database host or merge a host-side snapshot.",
    }


def collect_os_via_ssh(ssh_host: str, ssh_user: str, use_sudo: bool, data_dir: Optional[str], settings: Dict[str, Any], timeout: int) -> Dict[str, Any]:
    """Stream this read-only collector over SSH and return JSON from the database host."""
    if shutil.which("ssh") is None:
        raise RuntimeError("ssh was not found in PATH")
    if not re.fullmatch(r"[A-Za-z0-9._:-]+", ssh_host or ""):
        raise RuntimeError("--ssh-host contains unsupported characters")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]*", ssh_user or ""):
        raise RuntimeError("--ssh-user contains unsupported characters")
    relevant_names = {"ssl", "ssl_cert_file", "logging_collector", "log_destination", "log_directory", "log_filename"}
    payload = {
        "data_dir": data_dir,
        "settings": {name: item for name, item in settings.items() if name in relevant_names},
    }
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    remote_parts = (["sudo", "-n"] if use_sudo else []) + ["python3", "-", "__remote-os", "--payload", encoded]
    source = Path(__file__).read_text(encoding="utf-8")
    proc = subprocess.run(
        [
            "ssh", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", f"ConnectTimeout={max(1, min(timeout, 30))}", f"{ssh_user}@{ssh_host}", shlex.join(remote_parts),
        ],
        input=source, text=True, capture_output=True, timeout=max(30, timeout * 2), check=False,
    )
    if proc.returncode:
        detail = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else f"ssh exited {proc.returncode}"
        raise RuntimeError(detail)
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(f"remote collector returned invalid JSON: {exc}") from exc
    result.update({
        "collection_transport": "ssh", "ssh_host": ssh_host, "ssh_user": ssh_user, "ssh_sudo": use_sudo,
        "note": "OS and bounded PostgreSQL log evidence were collected from the database host over SSH. Raw log lines were not retained.",
    })
    return result


def collect_snapshot(
    dsn: str,
    include_os: bool,
    timeout: int,
    cluster: str,
    hosttype: str = "local",
    ssh_host: Optional[str] = None,
    ssh_user: Optional[str] = None,
    ssh_sudo: bool = False,
) -> Dict[str, Any]:
    postgres = collect_postgres(dsn, timeout)
    server = postgres.get("server") or {}
    data_dir = server.get("data_directory")
    managed_aws = is_amazon_managed(server)
    osdata: Optional[Dict[str, Any]] = None
    os_error: Optional[str] = None
    if managed_aws:
        os_skip_reason = "Amazon RDS/Aurora does not provide database-host filesystem or kernel access"
    elif not include_os:
        os_skip_reason = "--no-os was requested"
    else:
        os_skip_reason = None
        try:
            if hosttype == "remote-host":
                osdata = collect_os_via_ssh(str(ssh_host), str(ssh_user), ssh_sudo, data_dir, postgres.get("settings") or {}, timeout)
            else:
                osdata = collect_os(data_dir, postgres.get("settings") or {})
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            os_error = str(exc)
            os_skip_reason = f"host evidence collection failed: {exc}"
            postgres.setdefault("collection_warnings", []).append(os_skip_reason)
    return {
        "schema_version": 7,
        "cluster_name": cluster,
        "collected_at": utc_now(),
        "tool_version": VERSION,
        "postgres": postgres,
        "os": osdata,
        "collection": {
            "os_requested": include_os,
            "os_collected": osdata is not None,
            "os_skip_reason": os_skip_reason,
            "os_error": os_error,
            "hosttype": hosttype,
            "ssh_host": ssh_host if hosttype == "remote-host" else None,
            "ssh_user": ssh_user if hosttype == "remote-host" else None,
            "ssh_sudo": ssh_sudo if hosttype == "remote-host" else False,
        },
    }


def verification_for(fid: str) -> Tuple[str, str]:
    """Return a read-only command that independently verifies a finding."""
    sql = {
        "managed_environment": "SELECT current_setting('server_version'), EXISTS (SELECT 1 FROM pg_roles WHERE rolname='rds_superuser') AS rds_signal;",
        "fsync": "SHOW fsync;",
        "full_page_writes": "SHOW full_page_writes;",
        "autovacuum": "SHOW autovacuum;",
        "track_counts": "SHOW track_counts;",
        "restart_after_crash": "SHOW restart_after_crash;",
        "synchronous_commit": "SHOW synchronous_commit;",
        "config_file": "SELECT sourcefile, sourceline, name, setting, applied, error FROM pg_file_settings WHERE error IS NOT NULL OR NOT applied ORDER BY seqno;",
        "pending_restart": "SELECT name, setting, source, pending_restart FROM pg_settings WHERE pending_restart ORDER BY name;",
        "invalid_indexes": "SELECT indexrelid::regclass AS invalid_index, indrelid::regclass AS table_name FROM pg_index WHERE NOT indisvalid ORDER BY 1;",
        "xid_age": "SELECT datname, age(datfrozenxid) AS xid_age FROM pg_database ORDER BY xid_age DESC; SELECT n.nspname AS schema_name, c.relname AS table_name, age(c.relfrozenxid) AS xid_age FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind IN ('r','m') AND c.relfrozenxid <> '0'::xid ORDER BY xid_age DESC LIMIT 20;",
        "data_checksums": "SELECT current_setting('data_checksums', true) AS data_checksums;",
        "prepared_transactions": "SELECT gid, prepared, owner, database FROM pg_prepared_xacts ORDER BY prepared;",
        "version_support": "SHOW server_version;",
        "pitr": "SHOW archive_mode; SHOW archive_command; SELECT * FROM pg_stat_archiver;",
        "backup_evidence": "SELECT pg_is_in_recovery(), current_setting('archive_mode', true); -- Then verify the backup product, for example: pgbackrest info",
        "archive_failures": "SELECT archived_count, failed_count, last_archived_wal, last_archived_time, last_failed_wal, last_failed_time FROM pg_stat_archiver;",
        "rds_multiaz": "aws rds describe-db-instances --db-instance-identifier <instance> --query 'DBInstances[0].[MultiAZ,DBInstanceStatus]'",
        "ha_topology": "SELECT application_name, client_addr, state, sync_state, write_lag, flush_lag, replay_lag FROM pg_stat_replication ORDER BY application_name; SELECT status, sender_host, last_msg_receipt_time FROM pg_stat_wal_receiver;",
        "synchronous_ha": "SHOW synchronous_standby_names; SELECT application_name, state, sync_state FROM pg_stat_replication ORDER BY application_name;",
        "hba_access": "SELECT rule_number, type, database, user_name, address, auth_method, error FROM pg_hba_file_rules ORDER BY rule_number;",
        "hba_parse": "SELECT rule_number, file_name, line_number, error FROM pg_hba_file_rules WHERE error IS NOT NULL ORDER BY rule_number;",
        "hba_trust": "SELECT rule_number, type, database, user_name, address, auth_method FROM pg_hba_file_rules WHERE auth_method='trust' ORDER BY rule_number;",
        "hba_password": "SELECT rule_number, type, database, user_name, address, auth_method FROM pg_hba_file_rules WHERE auth_method IN ('md5','password') ORDER BY rule_number;",
        "hba_broad": "SELECT rule_number, type, database, user_name, address, auth_method FROM pg_hba_file_rules WHERE type IN ('host','hostnossl') AND address IN ('0.0.0.0/0','::0/0','::/0','all') AND auth_method <> 'reject';",
        "transport": "SHOW listen_addresses; SHOW ssl; SHOW ssl_min_protocol_version;",
        "password_encryption": "SHOW password_encryption;",
        "login_superusers": "SELECT rolname FROM pg_roles WHERE rolsuper AND rolcanlogin ORDER BY rolname;",
        "shared_buffers": "SHOW shared_buffers; SELECT pg_size_pretty(setting::bigint * current_setting('block_size')::bigint) FROM pg_settings WHERE name='shared_buffers';",
        "effective_cache_size": "SHOW effective_cache_size;",
        "max_connections": "SHOW max_connections; SELECT count(*) AS current_connections FROM pg_stat_activity;",
        "work_mem": "SHOW work_mem; SHOW hash_mem_multiplier; SHOW max_connections;",
        "connection_utilization": "SELECT count(*) AS used, current_setting('max_connections')::int AS maximum, round(100.0*count(*)/current_setting('max_connections')::int,1) AS percent FROM pg_stat_activity;",
        "connection_pooler": "SELECT application_name, state, count(*) FROM pg_stat_activity WHERE backend_type='client backend' GROUP BY application_name, state ORDER BY count(*) DESC;",
        "idle_transactions": "SELECT pid, usename, application_name, client_addr, now()-xact_start AS transaction_age, now()-state_change AS idle_age FROM pg_stat_activity WHERE state='idle in transaction' ORDER BY xact_start;",
        "idle_transaction_timeout": "SHOW idle_in_transaction_session_timeout;",
        "long_transactions": "SELECT pid, datname, usename, application_name, client_addr, now()-xact_start AS transaction_age, state, left(query,500) AS query FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY xact_start LIMIT 20;",
        "long_queries": "SELECT pid, datname, usename, application_name, client_addr, now()-query_start AS query_age, wait_event_type, wait_event, left(query,500) AS query FROM pg_stat_activity WHERE state='active' AND query_start IS NOT NULL ORDER BY query_start LIMIT 20;",
        "blocking": "SELECT pid, pg_blocking_pids(pid) AS blocked_by, wait_event_type, wait_event, left(query,500) AS query FROM pg_stat_activity WHERE cardinality(pg_blocking_pids(pid)) > 0;",
        "query_logging": "SHOW log_min_duration_statement; SHOW log_min_duration_sample; SHOW log_statement_sample_rate; SHOW log_statement;",
        "log_lock_waits": "SHOW log_lock_waits; SHOW deadlock_timeout;",
        "log_temp_files": "SHOW log_temp_files;",
        "log_autovacuum": "SHOW log_autovacuum_min_duration;",
        "log_checkpoints": "SHOW log_checkpoints;",
        "log_line_prefix": "SHOW log_destination; SHOW log_line_prefix;",
        "rds_log_access": "aws rds describe-db-log-files --db-instance-identifier <instance>",
        "log_collection": "SHOW logging_collector; SHOW log_destination; SHOW log_directory; SHOW log_filename;",
        "postgres_log_files": "SHOW logging_collector; SHOW log_directory; SHOW log_filename; -- On the DB host: ls -lht <resolved_log_directory> | head",
        "connection_logging": "SHOW log_connections; SHOW log_disconnections;",
        "track_io_timing": "SHOW track_io_timing;",
        "track_wal_io_timing": "SHOW track_wal_io_timing;",
        "pg_stat_statements": "SELECT extname, extversion FROM pg_extension WHERE extname='pg_stat_statements'; SHOW shared_preload_libraries;",
        "compute_query_id": "SHOW compute_query_id;",
        "auto_explain": "SHOW shared_preload_libraries; SELECT name, setting FROM pg_settings WHERE name LIKE 'auto_explain.%' ORDER BY name;",
        "query_text_size": "SHOW track_activity_query_size;",
        "track_functions": "SHOW track_functions;",
        "replication_slots": "SELECT slot_name, slot_type, active, restart_lsn, pg_size_pretty(pg_wal_lsn_diff(pg_current_wal_lsn(),restart_lsn)) AS retained_wal FROM pg_replication_slots ORDER BY active, slot_name;",
        "replication_lag": "SELECT application_name, client_addr, state, write_lag, flush_lag, replay_lag, pg_size_pretty(pg_wal_lsn_diff(sent_lsn,replay_lsn)) AS byte_gap FROM pg_stat_replication ORDER BY replay_lag DESC NULLS LAST;",
        "replication_state": "SELECT application_name, client_addr, state, sync_state FROM pg_stat_replication ORDER BY application_name;",
        "replay_paused": "SELECT pg_is_in_recovery(), pg_is_wal_replay_paused(), now()-pg_last_xact_replay_timestamp() AS replay_delay;",
        "deadlocks": "SELECT datname, deadlocks, stats_reset FROM pg_stat_database ORDER BY deadlocks DESC;",
        "cache_hit": "SELECT datname, blks_read, blks_hit, round(100.0*blks_hit/NULLIF(blks_read+blks_hit,0),2) AS hit_percent FROM pg_stat_database ORDER BY datname;",
        "temp_usage": "SELECT datname, temp_files, pg_size_pretty(temp_bytes) AS temp_bytes, stats_reset FROM pg_stat_database ORDER BY temp_bytes DESC;",
        "dead_tuple_proxy": "SELECT schemaname, relname, n_live_tup, n_dead_tup, round(100.0*n_dead_tup/NULLIF(n_live_tup+n_dead_tup,0),2) AS dead_percent, last_autovacuum FROM pg_stat_user_tables ORDER BY dead_percent DESC NULLS LAST LIMIT 20;",
        "stale_statistics": "SELECT schemaname, relname, n_live_tup, n_mod_since_analyze, last_analyze, last_autoanalyze FROM pg_stat_user_tables ORDER BY n_mod_since_analyze DESC LIMIT 20;",
        "large_seq_scans": "SELECT schemaname, relname, pg_size_pretty(pg_total_relation_size(relid)) AS size, seq_scan, idx_scan FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 20;",
        "partitioning_candidates": "SELECT n.nspname, c.relname, pg_size_pretty(pg_total_relation_size(c.oid)) AS size, c.relispartition FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE c.relkind='r' ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 20;",
        "unused_indexes": "SELECT schemaname, relname, indexrelname, idx_scan, pg_size_pretty(pg_relation_size(indexrelid)) AS size FROM pg_stat_user_indexes ORDER BY idx_scan, pg_relation_size(indexrelid) DESC LIMIT 30;",
        "duplicate_indexes": "SELECT indrelid::regclass AS table_name, array_agg(indexrelid::regclass) AS indexes FROM pg_index WHERE indisvalid GROUP BY indrelid, indkey, indclass, indcollation, indoption, indexprs::text, indpred::text HAVING count(*)>1;",
        "checkpoints": "SELECT * FROM pg_stat_checkpointer; -- PostgreSQL 17+; older versions: SELECT * FROM pg_stat_bgwriter;",
        "backend_fsync": "SELECT buffers_backend_fsync, stats_reset FROM pg_stat_bgwriter;",
    }
    os_commands = {
        "os_collection": "uname -a; test -r /proc/meminfo && head -20 /proc/meminfo",
        "tls_expiry": "openssl x509 -in <ssl_cert_file> -noout -subject -issuer -dates",
        "disk_space": "df -hT <postgres_data_directory>",
        "memory_pressure": "free -h; cat /proc/pressure/memory 2>/dev/null",
        "swap_usage": "free -h; cat /proc/vmstat | egrep 'pswpin|pswpout'",
        "oom_kills": "grep -E 'oom_kill|oom_reaper' /proc/vmstat; journalctl -k --no-pager | grep -iE 'out of memory|killed process'",
        "load_average": "uptime; nproc; cat /proc/loadavg",
        "data_filesystem": "findmnt -T <postgres_data_directory> -o TARGET,SOURCE,FSTYPE,OPTIONS",
        "overcommit": "sysctl vm.overcommit_memory vm.overcommit_ratio vm.overcommit_kbytes; grep -E 'CommitLimit|Committed_AS' /proc/meminfo",
        "dirty_ratio": "sysctl vm.dirty_ratio vm.dirty_background_ratio vm.dirty_bytes vm.dirty_background_bytes",
        "thp": "cat /sys/kernel/mm/transparent_hugepage/enabled; cat /sys/kernel/mm/transparent_hugepage/defrag",
        "swappiness": "sysctl vm.swappiness; vmstat 1 5",
        "explicit_huge_pages": "grep -E 'HugePages|Hugepagesize|Hugetlb' /proc/meminfo; sysctl vm.nr_hugepages",
        "sysv_shared_memory": "sysctl kernel.shmmax kernel.shmall; getconf PAGE_SIZE",
        "open_file_limit": "cat /proc/$(head -1 <postgres_data_directory>/postmaster.pid)/limits | grep -i 'open files'",
        "process_limit": "cat /proc/$(head -1 <postgres_data_directory>/postmaster.pid)/limits | grep -i 'processes'",
        "system_file_limit": "sysctl fs.file-max; cat /proc/sys/fs/file-nr",
        "socket_backlog": "sysctl net.core.somaxconn",
        "aio_capacity": "sysctl fs.aio-nr fs.aio-max-nr",
        "numa_zone_reclaim": "sysctl vm.zone_reclaim_mode; lscpu | grep -i numa",
        "cpu_governor": "grep . /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor 2>/dev/null | sort -u",
        "storage_scheduler": "findmnt -T <postgres_data_directory> -o SOURCE,TARGET,FSTYPE; grep . /sys/block/*/queue/{scheduler,rotational,read_ahead_kb,nr_requests} 2>/dev/null",
        "kernel_semaphores": "sysctl kernel.sem; ipcs -s",
    }
    if fid in sql:
        command = sql[fid]
        return ("AWS CLI" if command.startswith("aws ") else "SQL", command)
    if fid in os_commands:
        return "OS", os_commands[fid]
    return "Snapshot", "python3 pg_health_rank.py collect --clustername <name> --hosttype <local|remote-host> --dsn '<dsn>' -o verification.json"


def finding(fid: str, category: str, status: str, penalty: int, title: str, evidence: str, recommendation: str = "", doc: str = "", scope: str = "") -> Dict[str, Any]:
    resolved_scope = scope or ("os" if fid in OS_FINDING_IDS else "database")
    command_type, command = verification_for(fid)
    return {"id": fid, "scope": resolved_scope, "category": category, "status": status, "penalty": penalty, "title": title, "evidence": evidence, "recommendation": recommendation, "verification_type": command_type, "verification_command": command, "reference": DOCS.get(doc, doc)}


def assess(snapshot: Dict[str, Any], profile: str = "dedicated", require_pitr: bool = False, require_ha: bool = False) -> Dict[str, Any]:
    pg = snapshot.get("postgres") or {}
    server = pg.get("server") or {}
    managed_aws = is_amazon_managed(server)
    settings = pg.get("settings") or {}
    metrics = pg.get("metrics") or {}
    osdata = snapshot.get("os") or {}
    results: List[Dict[str, Any]] = []

    def s(name: str) -> Optional[str]:
        item = settings.get(name)
        return None if not item else str(item.get("setting"))

    def add(*args: Any, **kwargs: Any) -> None:
        results.append(finding(*args, **kwargs))

    def boolean_setting(name: str, category: str, penalty: int, title: str, recommendation: str, desired: bool = True, doc: str = "") -> None:
        value = _bool(s(name))
        if value is None:
            add(name, category, "unknown", 0, title, f"{name} was not collected", recommendation, doc)
        elif value == desired:
            add(name, category, "pass", 0, title, f"{name}={s(name)}", "", doc)
        else:
            add(name, category, "fail", penalty, title, f"{name}={s(name)}", recommendation, doc)

    if managed_aws:
        add("managed_environment", "operations", "info", 0, f"Environment detected as {environment_label(server)}", "RDS-specific PostgreSQL role/settings signals were detected", "Use the AWS RDS console/API and CloudWatch for host, Multi-AZ, and log-export evidence.")

    if snapshot.get("os") is None and managed_aws:
        skip_reason = (snapshot.get("collection") or {}).get("os_skip_reason") or "managed database hosts do not expose OS evidence"
        add("os_collection", "operations", "info", 0, f"Host OS checks were skipped for {environment_label(server)}", skip_reason, "Use Amazon RDS Enhanced Monitoring and CloudWatch metrics for host-level evidence; Linux filesystem and kernel checks are not applicable through the database connection.")
    elif snapshot.get("os") is None:
        collection = snapshot.get("collection") or {}
        reason = collection.get("os_skip_reason") or "snapshot.os is null; --no-os was used or host collection was unavailable"
        recommendation = "Fix SSH connectivity, strict host-key trust, Python availability, or non-interactive sudo on the database node, then recollect." if collection.get("hosttype") == "remote-host" else "Run collection on the database host without --no-os. For a remote database, use --hosttype remote-host instead of scoring the client machine."
        add("os_collection", "operations", "unknown", 0, "OS evidence was not collected", reason, recommendation)
    elif osdata.get("platform") != "Linux":
        add("os_collection", "operations", "info", 0, "Linux-specific OS assessment is unavailable", f"collector_platform={osdata.get('platform')}, release={osdata.get('platform_release')}", "The PostgreSQL evidence is valid, but Linux kernel checks require running the collector on the Linux database host.")
    else:
        add("os_collection", "operations", "pass", 0, "Linux OS evidence was collected on this host", f"hostname={osdata.get('hostname')}, release={osdata.get('platform_release')}")

    # Durability and recoverability.
    boolean_setting("fsync", "reliability", 12, "WAL durability is enabled", "Set fsync=on; off can cause unrecoverable corruption after a crash.", doc="memory")
    boolean_setting("full_page_writes", "reliability", 8, "Full-page WAL protection is enabled", "Set full_page_writes=on unless a rigorously validated storage design makes it unnecessary.")
    boolean_setting("autovacuum", "reliability", 10, "Autovacuum is enabled", "Set autovacuum=on and tune it per large/high-churn tables.", doc="autovacuum")
    boolean_setting("track_counts", "reliability", 4, "Statistics required by autovacuum are enabled", "Set track_counts=on.", doc="monitoring")
    boolean_setting("restart_after_crash", "reliability", 3, "Automatic crash recovery is enabled", "Set restart_after_crash=on unless an external supervisor intentionally owns this policy.")
    sync = s("synchronous_commit")
    if sync is None:
        add("synchronous_commit", "reliability", "unknown", 0, "Commit durability policy", "not collected")
    elif sync == "off":
        add("synchronous_commit", "reliability", "warn", 4, "Commit durability is relaxed", "synchronous_commit=off", "Use on for transactions that must not be lost after an OS/database crash.")
    else:
        add("synchronous_commit", "reliability", "pass", 0, "Commit durability policy", f"synchronous_commit={sync}")

    config_issues = pg.get("config_issues")
    if config_issues is None:
        add("config_file", "reliability", "unknown", 0, "Configuration files parse and apply", "pg_file_settings was not readable")
    else:
        actual_errors = [x for x in config_issues if x.get("error")]
        if actual_errors:
            add("config_file", "reliability", "fail", 8, "Configuration file errors detected", f"{len(actual_errors)} error(s)", "Fix errors before the next reload or restart.")
        else:
            add("config_file", "reliability", "pass", 0, "Configuration files parse", "no parser errors reported")
    pending = [x for x in settings.values() if x.get("pending_restart") is True or str(x.get("pending_restart")).lower() == "true"]
    if pending:
        add("pending_restart", "operations", "warn", 2, "Settings are waiting for restart", ", ".join(x["name"] for x in pending[:8]), "Schedule and verify a controlled restart.")
    else:
        add("pending_restart", "operations", "pass", 0, "No settings are waiting for restart", "pending_restart=false for collected settings")

    risk = metrics.get("risk") or {}
    invalid = _int(risk.get("invalid_indexes"))
    if invalid is not None:
        invalid_names = ", ".join(str(value) for value in (risk.get("invalid_index_names") or [])[:10])
        invalid_evidence = f"invalid_indexes={invalid}" + (f"; indexes={invalid_names}" if invalid_names else "")
        add("invalid_indexes", "reliability", "fail" if invalid else "pass", 5 if invalid else 0, "Indexes are valid", invalid_evidence, "Investigate and rebuild invalid indexes concurrently where safe." if invalid else "")
    xid_age = _int(risk.get("max_database_xid_age"))
    freeze_max = _int(s("autovacuum_freeze_max_age"))
    if xid_age is not None and freeze_max:
        ratio = xid_age / freeze_max
        status, penalty = ("fail", 8) if ratio >= 0.9 else (("warn", 4) if ratio >= 0.7 else ("pass", 0))
        xid_parts = [f"oldest database age={xid_age} ({ratio:.0%} of autovacuum_freeze_max_age)"]
        if risk.get("oldest_database"):
            xid_parts.append(f"database={risk['oldest_database']}")
        if risk.get("oldest_table_current_database"):
            xid_parts.append(f"current_database_table={risk['oldest_table_current_database']}")
        table_xid_age = _int(risk.get("max_table_xid_age_current_database"))
        if table_xid_age is not None:
            xid_parts.append(f"table_xid_age={table_xid_age}")
        add("xid_age", "reliability", status, penalty, "Transaction ID wraparound headroom", "; ".join(xid_parts), "Use the read-only verification SQL to identify every affected database/table, then plan VACUUM through normal change control." if penalty else "", "autovacuum")
    checksum = metrics.get("checksum") or {}
    if checksum.get("data_checksums") is False:
        add("data_checksums", "reliability", "warn", 2, "Data checksums are disabled", "checksum_version=0", "Consider enabling checksums during a planned maintenance workflow; validate backup/restore first.")
    elif checksum.get("data_checksums") is True:
        add("data_checksums", "reliability", "pass", 0, "Data checksums are enabled", f"checksum_version={checksum.get('checksum_version')}")
    prepared = _int(risk.get("prepared_transactions"))
    if prepared:
        gids = ", ".join(str(value) for value in (risk.get("prepared_transaction_gids") or [])[:10])
        add("prepared_transactions", "reliability", "warn", 3, "No abandoned prepared transactions", f"prepared_transactions={prepared}" + (f"; gids={gids}" if gids else ""), "Confirm every prepared transaction belongs to a live two-phase-commit coordinator; resolve abandoned entries carefully.")
    elif prepared == 0:
        add("prepared_transactions", "reliability", "pass", 0, "No abandoned prepared transactions", "prepared_transactions=0")

    version_num = _int((pg.get("server") or {}).get("server_version_num"), 0) or 0
    major = version_num // 10000
    if major and major not in SUPPORTED_MAJORS:
        add("version_support", "reliability", "fail", 6, "PostgreSQL major version is supported", f"major={major}; embedded baseline date={BASELINE_AS_OF}", "Upgrade to a currently supported major release and verify the live PostgreSQL versioning page.", "versioning")
    elif major:
        add("version_support", "reliability", "pass", 0, "PostgreSQL major version is supported", f"major={major}; embedded baseline date={BASELINE_AS_OF}", "", "versioning")

    if require_pitr:
        archive_mode = s("archive_mode")
        if archive_mode in {"on", "always"}:
            add("pitr", "reliability", "pass", 0, "WAL archiving is enabled", f"archive_mode={archive_mode}")
        else:
            add("pitr", "reliability", "fail", 8, "PITR requirement is not met", f"archive_mode={archive_mode}", "Configure and continuously test WAL archiving and base backups.")
        add("backup_evidence", "reliability", "unknown", 0, "Backup freshness and restore testing are verified", "PostgreSQL alone does not expose backup-system freshness or restore-test success", "Attach metadata from the backup system; do not infer recoverability from archive_mode alone.")

    archiver = metrics.get("archiver") or {}
    failed_archives = _int(archiver.get("failed_count"))
    if failed_archives:
        latest_failure = archiver.get("last_failed_time")
        latest_success = archiver.get("last_archived_time")
        unresolved = latest_failure and (not latest_success or str(latest_failure) > str(latest_success))
        add("archive_failures", "reliability", "fail" if unresolved else "warn", 5 if unresolved else 2, "WAL archiving has no unresolved failures", f"failed_count={failed_archives}, last_failed={latest_failure}, last_success={latest_success}", "Inspect the archive command/library, destination capacity, permissions, and retry state.")
    elif failed_archives == 0 and s("archive_mode") in {"on", "always"}:
        add("archive_failures", "reliability", "pass", 0, "WAL archiving has no observed failures", "failed_count=0")

    repl = metrics.get("replication") or {}
    server_in_recovery = server.get("in_recovery") is True
    connected_standbys = _int(repl.get("connected_standbys"), 0) or 0
    streaming_standbys = _int(repl.get("streaming_standbys"), 0) or 0
    synchronous_standbys = _int(repl.get("synchronous_standbys"), 0) or 0
    asynchronous_standbys = _int(repl.get("asynchronous_standbys"), 0) or 0
    streaming_receivers = _int(repl.get("streaming_wal_receivers"), 0) or 0
    if managed_aws:
        add("rds_multiaz", "reliability", "unknown", 0, "Amazon RDS Multi-AZ status requires AWS control-plane evidence", f"environment={environment_label(server)}; pg_stat_replication cannot prove the AWS-managed standby deployment", "Verify Multi-AZ status, instance/cluster health, recent failovers, and events with the RDS console or DescribeDBInstances/DescribeDBClusters API.", AWS_RDS_MULTIAZ)
    if server_in_recovery:
        if streaming_receivers:
            add("ha_topology", "reliability", "pass", 0, "Streaming-replica signal is present", f"role=standby, streaming_wal_receivers={streaming_receivers}, message_age_seconds={repl.get('wal_receiver_message_age_seconds')}", "Verify upstream redundancy, promotion/fencing, client routing, and failover tests outside PostgreSQL.", "replication")
        else:
            add("ha_topology", "reliability", "fail" if require_ha else "warn", 8 if require_ha else 3, "Standby is actively receiving WAL", f"role=standby, wal_receivers={repl.get('wal_receivers')}, streaming_wal_receivers={streaming_receivers}", "Restore the WAL receiver and investigate connectivity, slots, credentials, timelines, and upstream availability.", "replication")
    elif streaming_standbys:
        add("ha_topology", "reliability", "pass", 0, "Streaming-replica signal is present", f"role=primary, connected={connected_standbys}, streaming={streaming_standbys}, synchronous={synchronous_standbys}, asynchronous={asynchronous_standbys}", "A connected replica does not prove automated failover; verify orchestration, fencing, routing, monitoring, and restore procedures.", "replication")
    elif connected_standbys:
        add("ha_topology", "reliability", "fail" if require_ha else "warn", 8 if require_ha else 3, "Connected standbys are streaming", f"role=primary, connected={connected_standbys}, streaming=0, non_streaming={repl.get('non_streaming_standbys')}", "Inspect pg_stat_replication state and primary/standby logs; restore streaming before relying on HA.", "replication")
    elif managed_aws:
        add("ha_topology", "reliability", "info", 0, "No user-visible streaming replica was detected", "role=primary, connected_standbys=0; an AWS-managed Multi-AZ standby may not be visible in pg_stat_replication", "Use AWS control-plane evidence to decide whether the HA requirement is met; do not treat an empty pg_stat_replication view as proof that Multi-AZ is absent.", AWS_RDS_MULTIAZ)
    else:
        add("ha_topology", "reliability", "fail" if require_ha else "info", 8 if require_ha else 0, "Streaming-replica signal is present", "role=primary, connected_standbys=0", "Configure and continuously monitor at least one streaming standby if this service requires database-level HA.", "replication")
    synchronous_names = s("synchronous_standby_names") or ""
    if synchronous_names and synchronous_standbys == 0 and not server_in_recovery:
        add("synchronous_ha", "reliability", "fail", 6, "Configured synchronous standby requirement is satisfied", f"synchronous_standby_names={synchronous_names}, synchronous_streaming_standbys=0", "Restore an eligible synchronous standby immediately; commits requiring synchronous acknowledgement may wait.", "replication")
    elif synchronous_names and not server_in_recovery:
        add("synchronous_ha", "reliability", "pass", 0, "Configured synchronous standby requirement is satisfied", f"synchronous_standby_names={synchronous_names}, synchronous_streaming_standbys={synchronous_standbys}", "", "replication")

    # HBA and transport security.
    hba = pg.get("hba_rules")
    listen = s("listen_addresses") or ""
    ssl = _bool(s("ssl"))
    remote_listen = listen not in {"", "localhost", "127.0.0.1", "::1"}
    if hba is None:
        add("hba_access", "security", "unknown", 0, "HBA rules are assessable", "pg_hba_file_rules was not readable", "Run as a role allowed to read pg_hba_file_rules.", "hba")
    else:
        errors = [r for r in hba if r.get("error")]
        add("hba_parse", "security", "fail" if errors else "pass", 10 if errors else 0, "HBA file parses cleanly", f"{len(errors)} HBA error(s)", "Correct invalid HBA lines and reload." if errors else "", "hba")
        remote_trust = [r for r in hba if r.get("auth_method") == "trust" and r.get("type") != "local"]
        local_trust = [r for r in hba if r.get("auth_method") == "trust" and r.get("type") == "local"]
        if remote_trust:
            add("hba_trust", "security", "fail", 12, "Remote clients cannot use trust authentication", f"{len(remote_trust)} remote trust rule(s)", "Replace trust with SCRAM, certificate, GSSAPI, or another identity-verifying method.", "hba")
        elif local_trust:
            add("hba_trust", "security", "warn", 3, "Trust authentication is narrowly controlled", f"{len(local_trust)} local trust rule(s)", "Confirm local OS access is sufficiently restricted; prefer peer where suitable.", "hba")
        else:
            add("hba_trust", "security", "pass", 0, "Trust authentication is absent", "no trust rules")
        weak_password = [r for r in hba if r.get("auth_method") in {"password", "md5"}]
        if weak_password:
            methods = sorted({r.get("auth_method") for r in weak_password})
            add("hba_password", "security", "warn", 4, "HBA uses modern authentication", f"legacy/cleartext methods: {', '.join(methods)}", "Migrate password verifiers and HBA rules to scram-sha-256; require encryption for password transport.", "hba")
        else:
            add("hba_password", "security", "pass", 0, "No MD5 or cleartext password HBA rules", "none found")
        broad_plain = [r for r in hba if r.get("type") in {"host", "hostnossl"} and r.get("address") in {"0.0.0.0/0", "::0/0", "::/0", "all"} and r.get("auth_method") != "reject"]
        if broad_plain:
            add("hba_broad", "security", "fail", 6, "Broad network rules require encrypted transport", f"{len(broad_plain)} broad host/hostnossl rule(s)", "Narrow CIDRs and use hostssl (or hostgssenc) with a valid transport configuration.", "hba")
    if remote_listen and not ssl:
        add("transport", "security", "warn", 5, "Remote listener has encrypted transport available", f"listen_addresses={listen}, ssl={s('ssl')}", "Enable TLS or ensure an independently verified private/encrypted network boundary.", "hba")
    else:
        add("transport", "security", "pass", 0, "Listener/transport posture", f"listen_addresses={listen}, ssl={s('ssl')}")
    password_encryption = s("password_encryption")
    if password_encryption and password_encryption != "scram-sha-256":
        add("password_encryption", "security", "warn", 3, "New password verifiers use SCRAM", f"password_encryption={password_encryption}", "Set password_encryption=scram-sha-256 and rotate existing passwords before changing HBA rules.", "hba")
    elif password_encryption:
        add("password_encryption", "security", "pass", 0, "New password verifiers use SCRAM", password_encryption)
    superusers = _int(risk.get("login_superusers"))
    if superusers is not None:
        status, penalty = ("warn", 2) if superusers > 2 else ("pass", 0)
        superuser_names = ", ".join(str(value) for value in (risk.get("login_superuser_names") or [])[:20])
        add("login_superusers", "security", status, penalty, "Login-capable superusers are minimized", f"login_superusers={superusers}" + (f"; roles={superuser_names}" if superuser_names else ""), "Review necessity, use named audited accounts, and prefer narrowly scoped predefined roles." if penalty else "")
    certificate = osdata.get("tls_certificate")
    if ssl and certificate:
        days = _int(certificate.get("days_remaining"))
        if days is not None:
            status, penalty = ("fail", 7) if days < 0 else (("warn", 4) if days < 30 else (("warn", 2) if days < 60 else ("pass", 0)))
            add("tls_expiry", "security", status, penalty, "TLS certificate is not near expiration", f"days_remaining={days}, expires={certificate.get('expires_at')}", "Renew and deploy the certificate through the normal secure process." if penalty else "")
        elif certificate.get("error"):
            add("tls_expiry", "security", "unknown", 0, "TLS certificate expiration is known", certificate["error"], "Run OS collection on the database host with certificate read access.")

    # Memory, connection, disk and Linux behavior.
    memory = osdata.get("memory") or {}
    ram = _int(memory.get("MemTotal"))
    shared = setting_bytes(settings.get("shared_buffers"))
    if ram and shared is not None:
        ratio = shared / ram
        if profile == "dedicated":
            status, penalty = ("fail", 7) if ratio > 0.5 else (("warn", 4) if ratio < 0.10 or ratio > 0.40 else ("pass", 0))
            rec = "Use roughly 15–40% as an initial dedicated-host envelope, then benchmark; PostgreSQL documents 25% as a starting point and says over 40% is unlikely to help."
        else:
            status, penalty, rec = ("warn", 2, "On a shared host, validate this allocation against every co-resident service and cgroup/container limit.") if ratio > 0.25 else ("pass", 0, "")
        add("shared_buffers", "resources", status, penalty, "Shared buffer allocation fits host memory", f"{human_bytes(shared)} = {ratio:.1%} of {human_bytes(ram)}", rec if penalty else "", "memory")
    else:
        add("shared_buffers", "resources", "unknown", 0, "Shared buffer allocation fits host memory", "host RAM or shared_buffers unavailable", "Run collection on the database host.", "memory")
    effective = setting_bytes(settings.get("effective_cache_size"))
    if ram and effective is not None:
        ratio = effective / ram
        status, penalty = ("warn", 3) if ratio < 0.35 or ratio > 1.0 else ("pass", 0)
        add("effective_cache_size", "resources", status, penalty, "Planner cache estimate is plausible", f"{ratio:.1%} of host RAM", "Set this planner estimate to memory realistically available for PostgreSQL and OS cache; it is not an allocation." if penalty else "", "memory")
    max_conn = _int(s("max_connections"))
    if max_conn is not None:
        status, penalty = ("fail", 6) if max_conn > 1000 else (("warn", 3) if max_conn > 500 else ("pass", 0))
        add("max_connections", "resources", status, penalty, "Connection capacity avoids excessive process overhead", f"max_connections={max_conn}", "Use a connection pool and lower max_connections after measuring peak demand." if penalty else "", "kernel")
    work_mem = setting_bytes(settings.get("work_mem"))
    hash_multiplier = _float(s("hash_mem_multiplier"), 1.0) or 1.0
    if ram and work_mem is not None and max_conn:
        envelope = work_mem * hash_multiplier * max_conn
        ratio = envelope / ram
        status, penalty = ("fail", 6) if ratio > 1.0 else (("warn", 3) if ratio > 0.5 else ("pass", 0))
        add("work_mem", "resources", status, penalty, "Concurrent work-memory envelope is controlled", f"work_mem × hash_mem_multiplier × max_connections = {human_bytes(envelope)} ({ratio:.0%} of RAM)", "Remember this is per query operation, not per connection; lower the global value and use targeted session overrides." if penalty else "", "memory")
    disk = osdata.get("data_disk") or {}
    disk_used = _float(disk.get("used_percent"))
    if disk_used is not None:
        status, penalty = ("fail", 8) if disk_used >= 90 else (("warn", 4) if disk_used >= 80 else ("pass", 0))
        add("disk_space", "resources", status, penalty, "Data filesystem has free space", f"used={disk_used:.1f}%, free={human_bytes(disk.get('free_bytes'))}", "Add space or safely remove/archive data; preserve headroom for WAL, temp files, maintenance, and recovery." if penalty else "")
    if ram:
        available = _int(memory.get("MemAvailable"))
        if available is not None:
            ratio = available / ram
            status, penalty = ("fail", 5) if ratio < 0.05 else (("warn", 3) if ratio < 0.10 else ("pass", 0))
            add("memory_pressure", "resources", status, penalty, "Host has available memory headroom", f"MemAvailable={human_bytes(available)} ({ratio:.1%})", "Investigate memory consumers, connection/query memory, and container limits; avoid judging Linux by MemFree alone." if penalty else "")
        swap_total = _int(memory.get("SwapTotal"), 0) or 0
        swap_free = _int(memory.get("SwapFree"), 0) or 0
        swap_used = max(0, swap_total - swap_free)
        if swap_total:
            status, penalty = ("warn", 3) if swap_used > ram * 0.10 else ("pass", 0)
            add("swap_usage", "resources", status, penalty, "Swap consumption is limited", f"used={human_bytes(swap_used)} of {human_bytes(swap_total)}", "Check sustained swap-in/out and memory pressure; do not disable swap blindly." if penalty else "", "kernel_vm")
    vmstat = osdata.get("vmstat") or {}
    oom_kills = _int(vmstat.get("oom_kill"))
    if oom_kills:
        add("oom_kills", "resources", "fail", 5, "No OOM kills occurred in the kernel counter window", f"oom_kill={oom_kills}", "Correlate kernel logs with PostgreSQL crashes; reduce peak memory risk and review OOM protection.", "kernel")
    load_raw = osdata.get("loadavg_raw")
    cpus = _int(osdata.get("cpu_count"))
    if load_raw and cpus:
        one_minute = _float(str(load_raw).split()[0])
        if one_minute is not None:
            ratio = one_minute / cpus
            status, penalty = ("warn", 2) if ratio > 2.0 else ("pass", 0)
            add("load_average", "resources", status, penalty, "Point-in-time host load is bounded", f"1m load={one_minute:.2f}, CPUs={cpus}, ratio={ratio:.2f}", "Investigate CPU saturation and uninterruptible I/O; confirm with historical monitoring." if penalty else "")
    filesystem = osdata.get("data_filesystem") or {}
    if filesystem:
        fs_type = filesystem.get("filesystem")
        network_fs = fs_type in {"nfs", "nfs4", "cifs", "fuse.sshfs"}
        add("data_filesystem", "resources", "info" if network_fs else "pass", 0, "Data filesystem is identified", f"type={fs_type}, mount={filesystem.get('mountpoint')}, options={','.join(filesystem.get('mount_options') or [])}", "For network storage, validate PostgreSQL durability semantics, latency, failure behavior, and vendor support." if network_fs else "")
    sysctl = osdata.get("sysctl") or {}
    overcommit = _int(sysctl.get("vm.overcommit_memory"))
    if osdata and osdata.get("platform") == "Linux":
        if overcommit is None:
            add("overcommit", "resources", "unknown", 0, "Linux memory overcommit is explicit", "vm.overcommit_memory unavailable", "Collect /proc/sys/vm/overcommit_memory on the DB host.", "kernel")
        elif overcommit == 2:
            add("overcommit", "resources", "pass", 0, "Strict Linux overcommit is enabled", "vm.overcommit_memory=2", "", "kernel")
        else:
            penalty = 4 if profile == "dedicated" else 2
            add("overcommit", "resources", "warn", penalty, "Linux memory overcommit is explicit", f"vm.overcommit_memory={overcommit}", "PostgreSQL documents strict mode (2) as a way to reduce OOM-killer risk; size CommitLimit/ratio carefully before changing it.", "kernel")
        dirty_ratio = _int(sysctl.get("vm.dirty_ratio"))
        background_ratio = _int(sysctl.get("vm.dirty_background_ratio"))
        dirty_bytes = _int(sysctl.get("vm.dirty_bytes"), 0) or 0
        background_bytes = _int(sysctl.get("vm.dirty_background_bytes"), 0) or 0
        if dirty_bytes == 0 and dirty_ratio is not None and dirty_ratio > 20:
            add("dirty_ratio", "resources", "warn", 2, "Dirty-page limits avoid large writeback bursts", f"vm.dirty_ratio={dirty_ratio}", "Benchmark ratio- or byte-based thresholds for the storage system; this is a heuristic, not a universal PostgreSQL requirement.", "kernel_vm")
        elif background_bytes == 0 and background_ratio is not None and background_ratio > 10:
            add("dirty_ratio", "resources", "warn", 1, "Background writeback begins early", f"vm.dirty_background_ratio={background_ratio}", "Benchmark lower or byte-based thresholds for steadier writeback.", "kernel_vm")
        elif dirty_ratio is not None:
            add("dirty_ratio", "resources", "pass", 0, "Dirty-page thresholds are bounded", f"dirty_ratio={dirty_ratio}, background_ratio={background_ratio}, dirty_bytes={dirty_bytes}, background_bytes={background_bytes}")
        thp = (osdata.get("transparent_hugepage") or {}).get("enabled")
        if thp:
            selected = next((part.strip("[]") for part in thp.split() if part.startswith("[")), thp)
            if selected == "always":
                add("thp", "resources", "warn", 3, "Transparent Huge Pages are not forced", f"enabled={thp}", "Use madvise or never after platform-specific testing; PostgreSQL currently discourages THP because some users see degradation.", "memory")
            else:
                add("thp", "resources", "pass", 0, "Transparent Huge Pages are not forced", f"enabled={thp}", "", "memory")
        swappiness = _int(sysctl.get("vm.swappiness"))
        if swappiness is not None and swappiness > 60 and profile == "dedicated":
            add("swappiness", "resources", "warn", 2, "Swap policy is workload-tested", f"vm.swappiness={swappiness}", "Benchmark a lower value for disk-backed swap; do not disable swap blindly. Kernel guidance says the optimum is workload-dependent.", "kernel_vm")

        # Cross-check PostgreSQL and Linux kernel capacity rather than judging
        # isolated kernel values without database context.
        huge_setting = s("huge_pages")
        huge_status = s("huge_pages_status")
        huge_required = _int(s("shared_memory_size_in_huge_pages"))
        huge_total = _int(memory.get("HugePages_Total"), _int(sysctl.get("vm.nr_hugepages")))
        huge_free = _int(memory.get("HugePages_Free"))
        if huge_status == "on":
            enough = huge_required is None or huge_required < 0 or (huge_total is not None and huge_total >= huge_required)
            add("explicit_huge_pages", "resources", "pass" if enough else "warn", 0 if enough else 2, "PostgreSQL explicit huge pages are active and provisioned", f"huge_pages={huge_setting}, status={huge_status}, required={huge_required}, total={huge_total}, free={huge_free}", "Provision at least shared_memory_size_in_huge_pages plus headroom for other consumers." if not enough else "", "kernel")
        elif shared is not None and shared >= 8 * 1024**3:
            status, penalty = ("warn", 3) if huge_setting == "off" else ("warn", 2)
            add("explicit_huge_pages", "resources", status, penalty, "Large PostgreSQL shared memory can use explicit huge pages", f"shared_buffers={human_bytes(shared)}, huge_pages={huge_setting}, status={huge_status}, required={huge_required}, total={huge_total}", "Benchmark explicit huge pages; provision the reported required count and use huge_pages=try or on only after restart testing.", "kernel")
        elif huge_setting is not None:
            add("explicit_huge_pages", "resources", "info", 0, "Explicit huge-page posture is recorded", f"shared_buffers={human_bytes(shared)}, huge_pages={huge_setting}, status={huge_status}, required={huge_required}, total={huge_total}", "Explicit huge pages become more valuable with large shared memory; benchmark before enforcing huge_pages=on.", "kernel")

        shared_memory_type = s("shared_memory_type")
        shared_memory_bytes = setting_bytes(settings.get("shared_memory_size")) or shared
        shmmax = _int(sysctl.get("kernel.shmmax"))
        shmall_pages = _int(sysctl.get("kernel.shmall"))
        page_size = _int(osdata.get("page_size_bytes"), 4096) or 4096
        shmall_bytes = shmall_pages * page_size if shmall_pages is not None else None
        if shared_memory_type == "sysv" and shared_memory_bytes is not None:
            sufficient = shmmax is not None and shmall_bytes is not None and shmmax >= shared_memory_bytes and shmall_bytes >= shared_memory_bytes
            add("sysv_shared_memory", "resources", "pass" if sufficient else "fail", 0 if sufficient else 5, "System V shared-memory limits cover PostgreSQL", f"required={human_bytes(shared_memory_bytes)}, shmmax={human_bytes(shmmax)}, shmall_capacity={human_bytes(shmall_bytes)}", "Raise SHMMAX/SHMALL or return to PostgreSQL's normal mmap shared_memory_type after platform validation." if not sufficient else "", "kernel")
        elif shared_memory_type:
            add("sysv_shared_memory", "resources", "pass", 0, "PostgreSQL avoids a large System V shared-memory dependency", f"shared_memory_type={shared_memory_type}; shmmax={shmmax}; shmall_pages={shmall_pages}", "", "kernel")

        process = osdata.get("postgres_process") or {}
        limits = process.get("parsed_limits") or {}
        nofile = limits.get("Max open files") or {}
        max_files = _int(s("max_files_per_process"))
        nofile_soft = nofile.get("soft")
        nofile_ok = nofile.get("unlimited_soft") or (nofile_soft is not None and max_files is not None and nofile_soft >= max_files)
        if max_files is not None and nofile:
            add("open_file_limit", "reliability", "pass" if nofile_ok else "fail", 0 if nofile_ok else 5, "PostgreSQL open-file limit covers max_files_per_process", f"process_soft={nofile_soft or 'unlimited'}, max_files_per_process={max_files}", "Raise the service LimitNOFILE/ulimit or lower max_files_per_process only after capacity analysis." if not nofile_ok else "", "kernel")
        elif max_files is not None:
            add("open_file_limit", "reliability", "unknown", 0, "PostgreSQL process open-file limit is verified", "postmaster /proc limits were not readable", "Run host collection with permission to read the postmaster process limits.", "kernel")
        nproc = limits.get("Max processes") or {}
        autovacuum_capacity = max(_int(s("autovacuum_worker_slots"), 0) or 0, _int(s("autovacuum_max_workers"), 0) or 0)
        worker_need = (max_conn or 0) + autovacuum_capacity + (_int(s("max_wal_senders"), 0) or 0) + (_int(s("max_worker_processes"), 0) or 0) + 10
        nproc_soft = nproc.get("soft")
        nproc_ok = nproc.get("unlimited_soft") or (nproc_soft is not None and nproc_soft >= worker_need)
        if nproc:
            add("process_limit", "reliability", "pass" if nproc_ok else "fail", 0 if nproc_ok else 5, "PostgreSQL process limit covers configured workers", f"process_soft={nproc_soft or 'unlimited'}, estimated_need={worker_need}", "Raise the service/user process limit or reduce connection and worker settings after workload analysis." if not nproc_ok else "", "kernel")
        file_max = _int(sysctl.get("fs.file-max"))
        theoretical_files = (max_conn or 0) * (max_files or 0)
        if file_max is not None and theoretical_files:
            status, penalty = ("warn", 2) if file_max < theoretical_files else ("pass", 0)
            add("system_file_limit", "resources", status, penalty, "System-wide file limit covers the PostgreSQL envelope", f"fs.file-max={file_max}, max_connections x max_files_per_process={theoretical_files}", "Review system-wide file demand and raise fs.file-max with a persistent, tested configuration." if penalty else "", "kernel")

        somaxconn = _int(sysctl.get("net.core.somaxconn"))
        if somaxconn is not None and max_conn:
            status, penalty = ("warn", 2) if somaxconn < min(max_conn, 1024) else ("pass", 0)
            add("socket_backlog", "resources", status, penalty, "Socket listen backlog supports connection bursts", f"net.core.somaxconn={somaxconn}, max_connections={max_conn}", "Raise somaxconn persistently and validate burst behavior; a pooler remains preferable for connection storms." if penalty else "", "kernel")
        aio_max = _int(sysctl.get("fs.aio-max-nr"))
        aio_used = _int(sysctl.get("fs.aio-nr"))
        if aio_max is not None and aio_used is not None:
            utilization = aio_used / aio_max if aio_max else 1.0
            status, penalty = ("warn", 2) if utilization >= 0.80 else ("pass", 0)
            add("aio_capacity", "resources", status, penalty, "Kernel asynchronous-I/O capacity has headroom", f"fs.aio-nr={aio_used}, fs.aio-max-nr={aio_max}, utilization={utilization:.1%}, PostgreSQL io_method={s('io_method')}", "Identify AIO consumers and raise fs.aio-max-nr only if the selected PostgreSQL/storage I/O method uses this interface." if penalty else "", "kernel")

        zone_reclaim = _int(sysctl.get("vm.zone_reclaim_mode"))
        numa_nodes = _int(osdata.get("numa_node_count"), 0) or 0
        if zone_reclaim is not None:
            status, penalty = ("warn", 2) if zone_reclaim != 0 and profile == "dedicated" else ("pass", 0)
            add("numa_zone_reclaim", "resources", status, penalty, "NUMA zone reclaim does not restrict database cache", f"numa_nodes={numa_nodes}, vm.zone_reclaim_mode={zone_reclaim}", "Use 0 for general database caching unless NUMA-local workload partitioning has been measured and intentionally designed." if penalty else "", "kernel_vm")
        governors = osdata.get("cpu_governors") or []
        if governors:
            low_power = any(value in {"powersave", "ondemand"} for value in governors)
            status, penalty = ("warn", 1) if low_power and profile == "dedicated" else ("info", 0)
            add("cpu_governor", "resources", status, penalty, "CPU frequency policy matches latency requirements", f"governors={','.join(governors)}", "Benchmark performance or schedutil for latency-sensitive dedicated database hosts; retain power policies when energy or thermal goals take precedence." if low_power else "Dynamic governors can be appropriate; confirm latency under representative load.", "cpu_scaling")
        queue = osdata.get("storage_queue") or {}
        if queue:
            scheduler = queue.get("scheduler")
            rotational = queue.get("rotational")
            add("storage_scheduler", "resources", "info", 0, "Storage scheduler and queue are recorded", f"source={queue.get('source')}, scheduler={scheduler}, rotational={rotational}, read_ahead_kb={queue.get('read_ahead_kb')}, nr_requests={queue.get('nr_requests')}", "For NVMe/SSD, benchmark none versus mq-deadline; for rotational or shared storage, validate ordering/fairness with the storage vendor. There is no universal scheduler value.", "block_scheduler")
        sem = sysctl.get("kernel.sem")
        if sem:
            add("kernel_semaphores", "resources", "info", 0, "Kernel semaphore capacity is recorded", f"kernel.sem={sem}, PostgreSQL num_os_semaphores={s('num_os_semaphores')}", "Linux PostgreSQL normally uses POSIX semaphores without this System V limit; evaluate only for nonstandard builds/platforms.", "kernel")

    # Operability and observability.
    activity = metrics.get("activity") or {}
    total_conn = _int(activity.get("total"))
    if total_conn is not None and max_conn:
        util = total_conn / max_conn
        status, penalty = ("fail", 5) if util >= 0.9 else (("warn", 2) if util >= 0.75 else ("pass", 0))
        add("connection_utilization", "operations", status, penalty, "Connection slots have headroom", f"{total_conn}/{max_conn} ({util:.0%}) in use", "Investigate leaks/idle sessions, pool connections, and preserve emergency slots." if penalty else "")
    connection_profile = metrics.get("connection_profile") or {}
    client_backends = _int(connection_profile.get("client_backends"), total_conn) or 0
    idle_clients = _int(connection_profile.get("idle_client_backends"), _int(activity.get("idle"), 0)) or 0
    pooler_signal = connection_profile.get("pooler_signal_detected") is True
    pooler_pressure = bool(
        (max_conn is not None and max_conn >= 300)
        or idle_clients >= 100
        or (max_conn and client_backends / max_conn >= 0.70 and client_backends >= 50)
    )
    if pooler_pressure and not pooler_signal:
        add("connection_pooler", "operations", "warn", 3, "Connection pooling capacity is appropriate", f"max_connections={max_conn}, client_backends={client_backends}, idle_clients={idle_clients}, pooler_signal=false", "Evaluate PgBouncer or a managed pooler. Size pools from active concurrency, preserve reserved connections, and use transaction pooling only after checking session-state compatibility.")
    elif pooler_signal:
        add("connection_pooler", "operations", "pass", 0, "A connection-pooler signal is present", f"client_backends={client_backends}, idle_clients={idle_clients}", "Verify pool saturation, wait time, server reuse, and failure behavior in the pooler's own metrics.")
    else:
        add("connection_pooler", "operations", "info", 0, "Connection pooling need is reviewed", f"max_connections={max_conn}, client_backends={client_backends}, idle_clients={idle_clients}", "No strong single-snapshot need was detected; application churn and burst behavior still require historical monitoring.")
    idle_xact = _int(activity.get("idle_in_transaction"))
    if idle_xact is not None and idle_xact > 0:
        add("idle_transactions", "operations", "warn", 3, "No sessions are idle in transaction", f"idle_in_transaction={idle_xact}", "Fix application transaction handling and set an appropriate idle_in_transaction_session_timeout.")
    timeout_value = _int(s("idle_in_transaction_session_timeout"))
    if timeout_value == 0:
        add("idle_transaction_timeout", "operations", "warn", 2, "Idle transactions have a safety timeout", "idle_in_transaction_session_timeout=0", "Set a workload-appropriate nonzero timeout after reviewing long-running jobs.")
    oldest_xact = _float(activity.get("oldest_transaction_seconds"))
    if oldest_xact is not None:
        status, penalty = ("fail", 5) if oldest_xact >= 86400 else (("warn", 3) if oldest_xact >= 3600 else ("pass", 0))
        add("long_transactions", "operations", status, penalty, "Transactions are not excessively old", f"oldest_transaction_seconds={oldest_xact:.0f}", "Identify the owner and impact before canceling; long transactions retain dead tuples and can delay maintenance." if penalty else "")
    oldest_query = _float(activity.get("oldest_active_query_seconds"))
    if oldest_query is not None:
        status, penalty = ("warn", 2) if oldest_query >= 3600 else ("pass", 0)
        add("long_queries", "operations", status, penalty, "Active queries are within the review threshold", f"oldest_active_query_seconds={oldest_query:.0f}", "Review the plan, waits, progress views, and business purpose before intervening." if penalty else "")
    blocked = _int(activity.get("blocked_sessions"))
    if blocked is not None:
        status, penalty = ("warn", 3) if blocked else ("pass", 0)
        add("blocking", "operations", status, penalty, "Sessions are not blocked by other backends", f"blocked_sessions={blocked}", "Inspect pg_blocking_pids(), lock holders, transaction age, and application lock ordering." if penalty else "")

    logging_ok = any([
        s("log_min_duration_statement") not in {None, "-1"},
        s("log_min_duration_sample") not in {None, "-1"},
        s("log_statement") not in {None, "none"},
    ])
    if logging_ok:
        add("query_logging", "operations", "pass", 0, "Slow/problem query logging is configured", f"duration={s('log_min_duration_statement')}, sample_duration={s('log_min_duration_sample')}, sample_rate={s('log_statement_sample_rate')}, statement={s('log_statement')}", "", "logging")
    else:
        add("query_logging", "operations", "warn", 3, "Slow/problem query logging is configured", "no duration threshold or statement logging", "Prefer a measured log_min_duration_statement or log_min_duration_sample; avoid indiscriminate sensitive-data logging.", "logging")
    boolean_setting("log_lock_waits", "operations", 2, "Lock waits are logged", "Set log_lock_waits=on and tune deadlock_timeout for useful diagnostics.", doc="logging")
    log_temp = _int(s("log_temp_files"))
    if log_temp is not None:
        status, penalty = ("warn", 2) if log_temp < 0 else ("pass", 0)
        add("log_temp_files", "operations", status, penalty, "Temporary-file spills are logged", f"log_temp_files={log_temp}", "Set a measured threshold such as 64MB (65536kB), then tune work_mem only from observed workload evidence." if penalty else "", "logging")
    log_vacuum = _int(s("log_autovacuum_min_duration"))
    if log_vacuum is not None:
        status, penalty = ("warn", 2) if log_vacuum < 0 else ("pass", 0)
        add("log_autovacuum", "operations", status, penalty, "Autovacuum activity is logged", f"log_autovacuum_min_duration={log_vacuum}", "Set a nonnegative threshold appropriate to log volume so slow/skipped vacuum work is visible." if penalty else "", "logging")
    if s("log_checkpoints") is not None:
        boolean_setting("log_checkpoints", "operations", 1, "Checkpoint completion is logged", "Set log_checkpoints=on to diagnose checkpoint frequency and write time.", doc="logging")
    prefix = s("log_line_prefix")
    destination = s("log_destination") or ""
    if prefix is not None and "jsonlog" not in destination and "csvlog" not in destination:
        required_tokens = {"timestamp": ("%m", "%t"), "pid": ("%p",), "database": ("%d",), "user": ("%u",), "application": ("%a",)}
        missing = [name for name, alternatives in required_tokens.items() if not any(token in prefix for token in alternatives)]
        status, penalty = ("warn", 2) if missing else ("pass", 0)
        add("log_line_prefix", "operations", status, penalty, "Text logs contain correlation fields", f"log_line_prefix={prefix!r}; missing={','.join(missing) or 'none'}", "Include timestamp, PID, database, user, and application; consider client/session identifiers under your privacy policy." if penalty else "", "logging")
    collector = _bool(s("logging_collector"))
    if managed_aws:
        add("rds_log_access", "operations", "info", 0, "PostgreSQL logs require Amazon RDS or CloudWatch access", f"environment={environment_label(server)}, logging_collector={s('logging_collector')}, destination={destination or 'unknown'}", "Verify PostgreSQL log export to CloudWatch Logs, or use the RDS console/API to view and download database logs. Filesystem log paths are not directly accessible on RDS hosts.", AWS_RDS_LOGS)
    elif collector is not None:
        external_possible = not collector and "stderr" in destination
        add("log_collection", "operations", "info" if external_possible else "pass", 0, "Logs have an explicit collection path", f"logging_collector={s('logging_collector')}, destination={destination}", "When using stderr, verify systemd/container/platform collection, rotation, retention, access control, and alerting externally." if external_possible else "", "logging")
    log_files = osdata.get("postgres_logs") or {}
    if log_files:
        if log_files.get("readable"):
            counters = log_files.get("counters") or {}
            latest_names = ",".join(item.get("name", "") for item in (log_files.get("latest_files") or [])[:3]) or "none"
            noteworthy = sum(_int(counters.get(name), 0) or 0 for name in ("error", "fatal", "panic", "deadlock", "authentication_failure", "slow_statement"))
            add("postgres_log_files", "operations", "info", 0, "Recent PostgreSQL log files were summarized", f"directory={log_files.get('resolved_directory')}, sampled_files={log_files.get('sampled_files')}, sampled_lines={log_files.get('sampled_lines')}, latest={latest_names}, counters={json.dumps(counters, sort_keys=True)}", "Review the original logs and monitoring timeline for the counted events; this bounded sample stores no raw log lines." if noteworthy else "", "logging")
        else:
            add("postgres_log_files", "operations", "info", 0, "PostgreSQL log files were not directly readable", f"directory={log_files.get('resolved_directory')}, reason={log_files.get('reason')}", "If logs are in journald or another platform collector, review them there. Otherwise grant the collector narrowly scoped read access and rerun.", "logging")
    log_connections = _bool(s("log_connections"))
    log_disconnections = _bool(s("log_disconnections"))
    if log_connections is not None and log_disconnections is not None:
        status, penalty = ("warn", 1) if not (log_connections and log_disconnections) else ("pass", 0)
        add("connection_logging", "operations", status, penalty, "Connection lifecycle is auditable", f"log_connections={s('log_connections')}, log_disconnections={s('log_disconnections')}", "Enable both if log volume and privacy policy permit, or verify equivalent proxy/platform audit logs." if penalty else "", "logging")
    if _bool(s("track_io_timing")) is False:
        add("track_io_timing", "operations", "warn", 1, "I/O timing is available", "track_io_timing=off", "Measure overhead on the platform, then enable for better I/O diagnosis.", "monitoring")
    if _bool(s("track_wal_io_timing")) is False:
        add("track_wal_io_timing", "operations", "info", 0, "WAL I/O timing is available", "track_wal_io_timing=off", "Measure overhead, then consider enabling for WAL write/sync diagnosis.", "monitoring")
    extensions = {x.get("extname") for x in (metrics.get("extensions") or [])}
    preload = s("shared_preload_libraries") or ""
    if "pg_stat_statements" in extensions or "pg_stat_statements" in preload:
        add("pg_stat_statements", "operations", "pass", 0, "Query-level workload statistics are available", "pg_stat_statements detected")
        if s("compute_query_id") == "off":
            add("compute_query_id", "operations", "warn", 2, "Query identifiers are computed", "compute_query_id=off while pg_stat_statements is detected", "Use auto/on as appropriate and confirm query IDs populate monitoring views.", "monitoring")
    else:
        add("pg_stat_statements", "operations", "info", 0, "Query-level workload statistics are available", "pg_stat_statements not detected", "Consider pg_stat_statements, subject to your extension and restart policy.", "monitoring")
    if "auto_explain" in preload:
        add("auto_explain", "operations", "pass", 0, "Automatic plan capture is available", "auto_explain is preloaded")
    else:
        add("auto_explain", "operations", "info", 0, "Automatic plan capture is available", "auto_explain not preloaded", "Consider controlled auto_explain sampling for difficult production-only plans; avoid logging sensitive values and excessive plan volume.")
    query_size = _int(s("track_activity_query_size"))
    if query_size is not None:
        status, penalty = ("warn", 1) if query_size < 4096 else ("pass", 0)
        add("query_text_size", "operations", status, penalty, "Tracked query text is large enough for diagnosis", f"track_activity_query_size={query_size} bytes", "Consider at least 4096 bytes if important queries are truncated; this consumes memory per tracked backend." if penalty else "", "monitoring")
    if s("track_functions") == "none":
        add("track_functions", "operations", "info", 0, "Function-level timing can be enabled when needed", "track_functions=none", "For function-heavy workloads, consider pl or all after measuring overhead.", "monitoring")
    inactive_slots = _int(repl.get("inactive_slots"))
    retained = _float(repl.get("max_retained_wal_bytes"), 0) or 0
    if inactive_slots:
        penalty = 5 if retained >= 10 * 1024**3 else 2
        add("replication_slots", "operations", "warn", penalty, "Replication slots are actively consumed", f"inactive_slots={inactive_slots}, maximum retained WAL={human_bytes(retained)}", "Confirm consumers; cap retained WAL where supported and remove only slots proven obsolete.")
    max_replay_lag = _float(repl.get("max_replay_lag_seconds"))
    if max_replay_lag is not None:
        status, penalty = ("fail", 5) if max_replay_lag >= 300 else (("warn", 3) if max_replay_lag >= 30 else ("pass", 0))
        add("replication_lag", "operations", status, penalty, "Connected standby replay lag is bounded", f"max_replay_lag_seconds={max_replay_lag:.1f}", "Investigate network, WAL generation, standby I/O/CPU, replay conflicts, and long standby queries." if penalty else "", "replication")
    non_streaming = _int(repl.get("non_streaming_standbys"))
    if non_streaming:
        add("replication_state", "operations", "warn", 3, "Connected standbys are streaming", f"non_streaming_standbys={non_streaming}", "Inspect pg_stat_replication state and sender/receiver logs.", "replication")
    if repl.get("wal_replay_paused") is True:
        add("replay_paused", "operations", "fail", 5, "Standby WAL replay is running", "wal_replay_paused=true", "Confirm whether the pause is intentional; prolonged pause increases lag and retained WAL.", "replication")
    dbstats = metrics.get("database") or {}
    deadlocks = _int(dbstats.get("deadlocks"))
    if deadlocks:
        add("deadlocks", "operations", "warn", 2, "Deadlocks are absent in the statistics window", f"deadlocks={deadlocks}, since={dbstats.get('oldest_stats_reset')}", "Find affected queries in logs and standardize lock ordering.")
    reads = _int(dbstats.get("blks_read"), 0) or 0
    hits = _int(dbstats.get("blks_hit"), 0) or 0
    if reads + hits >= 10000:
        hit_ratio = hits / (reads + hits)
        status, penalty = ("warn", 2) if hit_ratio < 0.90 else ("pass", 0)
        add("cache_hit", "operations", status, penalty, "Database block cache-hit ratio is plausible", f"hit_ratio={hit_ratio:.1%}, blocks={reads+hits}", "Treat this as workload context, not a universal target; inspect query plans and physical I/O before changing memory." if penalty else "")
    temp_bytes = _int(dbstats.get("temp_bytes"))
    if temp_bytes is not None:
        status, penalty = ("warn", 2) if temp_bytes >= 10 * 1024**3 else ("pass", 0)
        add("temp_usage", "operations", status, penalty, "Temporary-file volume is bounded in the statistics window", f"temp_files={dbstats.get('temp_files')}, temp_bytes={human_bytes(temp_bytes)}, since={dbstats.get('oldest_stats_reset')}", "Use log_temp_files and pg_stat_statements to identify spill-heavy operations." if penalty else "")

    tables = metrics.get("table_health") or {}
    dead_tables = _int(tables.get("high_dead_tuple_tables"))
    if dead_tables is not None:
        status, penalty = ("warn", 3) if dead_tables else ("pass", 0)
        add("dead_tuple_proxy", "operations", status, penalty, "Tables avoid high dead-tuple estimates", f"affected_tables={dead_tables}, max_dead_ratio={tables.get('max_dead_tuple_ratio')}", "This is a bloat proxy, not a physical bloat measurement; inspect table-level vacuum history and use a validated bloat tool before rebuilding." if penalty else "", "monitoring")
    stale_tables = _int(tables.get("stale_analyze_tables"))
    if stale_tables:
        add("stale_statistics", "operations", "warn", 2, "Table planner statistics are reasonably current", f"stale_analyze_tables={stale_tables}", "Tune per-table analyze thresholds or run ANALYZE through normal operations after confirming workload impact.", "autovacuum")
    large_seq = _int(tables.get("large_seq_scan_tables"))
    if large_seq:
        add("large_seq_scans", "operations", "info", 0, "Large sequential-scan candidates are reviewed", f"candidate_tables={large_seq}", "Sequential scans can be correct; inspect plans, selectivity, and workload before adding indexes.")
    table_sizes = metrics.get("table_sizes") or []
    partition_candidates = []
    for table in table_sizes:
        size = _int(table.get("total_bytes"), 0) or 0
        changes = _int(table.get("tuples_changed"), 0) or 0
        if not table.get("is_partition") and table.get("relkind") == "r" and (size >= 100 * 1024**3 or (size >= 20 * 1024**3 and changes >= 10_000_000)):
            partition_candidates.append(table)
    if partition_candidates:
        names = ", ".join(f"{x.get('schema_name')}.{x.get('table_name')} ({human_bytes(x.get('total_bytes'))})" for x in partition_candidates[:5])
        add("partitioning_candidates", "operations", "info", 0, "Large-table partitioning candidates are reviewed", f"candidates={len(partition_candidates)}; largest={names}", "Evaluate partitioning only when query pruning, retention/deletion, bulk loading, or maintenance isolation will benefit. Size alone is not sufficient; choose a stable partition key and test plans/operations before migration.")
    indexes = metrics.get("index_health") or {}
    unused = _int(indexes.get("unused_large_indexes"))
    if unused:
        add("unused_indexes", "operations", "info", 0, "Large unused-index candidates are reviewed", f"candidates={unused}", "Stats can reset and indexes support constraints/rare jobs; verify over a representative period before removal.")
    duplicate = _int(indexes.get("duplicate_index_groups"))
    if duplicate:
        add("duplicate_indexes", "operations", "warn", 2, "No structurally duplicate index groups", f"duplicate_groups={duplicate}", "Review constraints, predicates, operator classes, and dependencies before removing any index.")
    checkpoint = metrics.get("checkpoint") or {}
    timed = _int(checkpoint.get("checkpoints_timed"), 0) or 0
    requested = _int(checkpoint.get("checkpoints_requested"), 0) or 0
    if timed + requested:
        requested_ratio = requested / (timed + requested)
        status, penalty = ("warn", 2) if requested >= 10 and requested_ratio > 0.30 else ("pass", 0)
        add("checkpoints", "operations", status, penalty, "Requested checkpoints are not excessive", f"timed={timed}, requested={requested}, requested_ratio={requested_ratio:.1%}, since={checkpoint.get('stats_reset')}", "Review max_wal_size, checkpoint_timeout, WAL generation, and storage throughput." if penalty else "")
    backend_fsync = _int(checkpoint.get("buffers_backend_fsync"))
    if backend_fsync:
        add("backend_fsync", "operations", "warn", 2, "Backends are not forced to issue fsync", f"buffers_backend_fsync={backend_fsync}", "Investigate checkpointer throughput and write pressure.")

    category_penalty = {name: 0 for name in CATEGORY_WEIGHTS}
    for item in results:
        category_penalty[item["category"]] += item["penalty"]
    category_scores = {name: max(0, weight - min(weight, category_penalty[name])) for name, weight in CATEGORY_WEIGHTS.items()}
    scope_category_scores: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for scope in SCOPE_LABELS:
        scope_category_scores[scope] = {}
        for category, maximum in CATEGORY_WEIGHTS.items():
            items = [item for item in results if item["scope"] == scope and item["category"] == category]
            evaluated_items = [item for item in items if item["status"] in {"pass", "warn", "fail"} and item["id"] != "os_collection"]
            penalty = sum(item["penalty"] for item in items)
            scope_category_scores[scope][category] = {
                "score": max(0, maximum - min(maximum, penalty)) if evaluated_items else None,
                "maximum": maximum,
                "evaluated_checks": len(evaluated_items),
                "total_findings": len(items),
            }
    score = sum(category_scores.values())
    rank = "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "D" if score >= 60 else "F"
    evaluated = sum(1 for x in results if x["status"] != "unknown")
    confidence = round(100 * evaluated / len(results)) if results else 0
    status_order = {"fail": 0, "warn": 1, "unknown": 2, "info": 3, "pass": 4}
    results.sort(key=lambda x: (status_order.get(x["status"], 9), -x["penalty"], x["id"]))
    ha_external = {
        "id": "ha_failover_readiness",
        "reason": "PostgreSQL views cannot confirm Amazon RDS Multi-AZ deployment state or AWS-managed failover readiness." if managed_aws else "pg_stat_replication proves current streaming state, not automated failover safety.",
        "required_evidence": "RDS DescribeDBInstances/DescribeDBClusters output, events, routing behavior, and a recent failover test." if managed_aws else "Failover-orchestrator health, quorum/fencing design, client routing, promotion runbook, and recent failover test.",
    }
    return {
        "score": score,
        "rank": rank,
        "confidence_percent": confidence,
        "profile": profile,
        "require_pitr": require_pitr,
        "require_ha": require_ha,
        "category_scores": {name: {"score": category_scores[name], "maximum": weight} for name, weight in CATEGORY_WEIGHTS.items()},
        "scope_category_scores": scope_category_scores,
        "summary": {status: sum(1 for x in results if x["status"] == status) for status in ("fail", "warn", "pass", "info", "unknown")},
        "findings": results,
        "collection_warnings": pg.get("collection_warnings") or [],
        "external_controls": [
            {"id": "backup_freshness", "reason": "PostgreSQL does not know whether the backup repository has a current usable backup.", "required_evidence": "Backup-system completion timestamp and integrity status."},
            {"id": "restore_testing", "reason": "A configured backup or WAL archive does not prove restorability.", "required_evidence": "Most recent automated restore-test result, achieved RPO, and achieved RTO."},
            {"id": "growth_trends", "reason": "Growth requires at least two observations over time.", "required_evidence": "Historical database, table, index, and WAL size samples."},
            {"id": "sustained_storage_latency", "reason": "Cumulative or instantaneous counters cannot establish a latency distribution.", "required_evidence": "Time-series read/write/fsync latency and queue-depth metrics."},
            {"id": "rare_index_usage", "reason": "A single statistics window cannot cover month-end or rare operational jobs.", "required_evidence": "Representative long-window index usage plus constraint/dependency review."},
            ha_external,
        ],
        "disclaimer": "This is a triage score, not a certification. Baselines are starting points; workload, HA topology, storage, container limits, and organizational controls can justify exceptions.",
    }


def markdown_report(snapshot: Dict[str, Any], report: Dict[str, Any]) -> str:
    pg = snapshot.get("postgres") or {}
    server = pg.get("server") or {}
    name = cluster_name(snapshot)
    collection = snapshot.get("collection") or {}
    host_evidence = collection.get("hosttype", "legacy snapshot")
    if collection.get("ssh_host"):
        host_evidence += f" ({collection['ssh_host']})"
    lines = [
        f"# {name} health report",
        "",
        f"**Rank: {report['rank']} — {report['score']}/100** (evidence confidence: {report['confidence_percent']}%)",
        "",
        f"Collected: {snapshot.get('collected_at', 'unknown')}  ",
        f"Server/instance: `{name}`; PostgreSQL {server.get('server_version', 'unknown')} / database `{server.get('database', 'unknown')}`  ",
        f"Environment: **{environment_label(server)}**  ",
        f"Host evidence: `{host_evidence}`  ",
        f"Profile: `{report['profile']}`; PITR required: `{report['require_pitr']}`; HA required: `{report['require_ha']}`",
        "",
        report["disclaimer"],
        "The verification commands shown below are read-only suggestions. The tool displays them but never executes them automatically.",
        "",
        "## At a glance",
        "",
        "| Metric | Value | Context |",
        "|---|---|---|",
        *[f"| {label} | {value} | {detail} |" for label, value, detail in report_facts(snapshot)],
        "",
        "## Scores by source",
        "",
    ]
    for scope, label in SCOPE_LABELS.items():
        lines += [f"### {label}", "", "| Category | Score | Evaluated checks |", "|---|---:|---:|"]
        for name, value in report["scope_category_scores"][scope].items():
            score_text = "N/A" if value["score"] is None else f"{value['score']}/{value['maximum']}"
            lines.append(f"| {name.title()} | {score_text} | {value['evaluated_checks']} |")
        lines.append("")
    recommendations = [item for item in report["findings"] if item["status"] in {"fail", "warn"} or (item.get("recommendation") and item["status"] in {"info", "unknown"})]
    lines += ["", "## Recommendations", ""]
    if recommendations:
        number = 1
        for scope, scope_label in SCOPE_LABELS.items():
            scope_items = [item for item in recommendations if item["scope"] == scope]
            if not scope_items:
                continue
            lines += [f"### {scope_label}", ""]
            for category in CATEGORY_WEIGHTS:
                category_items = [item for item in scope_items if item["category"] == category]
                if not category_items:
                    continue
                lines += [f"#### {category.title()}", ""]
                for item in category_items:
                    command = str(item.get("verification_command") or "").replace("`", "'")
                    lines.append(f"{number}. **[{item['status'].upper()}] {item['title']}** — {item['recommendation']} Evidence: {item['evidence']} Read-only verification ({item.get('verification_type','command')}): `{command}`")
                    number += 1
                lines.append("")
    else:
        lines.append("No immediate recommendations from the collected evidence.")
    lines += ["", "## Findings by category", ""]
    for scope, scope_label in SCOPE_LABELS.items():
        lines += [f"### {scope_label}", ""]
        for category in CATEGORY_WEIGHTS:
            category_items = [item for item in report["findings"] if item["scope"] == scope and item["category"] == category]
            lines += [f"#### {category.title()}", ""]
            if not category_items:
                lines += ["No applicable evidence was evaluated.", ""]
                continue
            lines += ["| Status | Finding | Evidence | Recommendation | Read-only verification |", "|---|---|---|---|---|"]
            for item in category_items:
                ref = f" ([reference]({item['reference']}))" if item.get("reference") else ""
                verification = f"{item.get('verification_type','Command')}: {item.get('verification_command','')}"
                values = [item["status"].upper(), item["title"] + ref, item["evidence"], item["recommendation"], verification]
                values = [str(v).replace("|", "\\|").replace("\n", " ") for v in values]
                lines.append("| " + " | ".join(values) + " |")
            lines.append("")
    if report["collection_warnings"]:
        lines += ["", "## Collection limitations", ""]
        lines.extend(f"- {warning}" for warning in report["collection_warnings"])
    lines += ["", "## Controls requiring external or historical evidence", ""]
    lines.extend(f"- **{item['id'].replace('_', ' ').title()}** — {item['reason']} Required: {item['required_evidence']}" for item in report["external_controls"])
    lines += ["", "## Baseline sources", ""]
    lines.extend(f"- [{name.replace('_', ' ').title()}]({url})" for name, url in DOCS.items())
    lines.append("")
    return "\n".join(lines)


def html_report(snapshot: Dict[str, Any], report: Dict[str, Any]) -> str:
    """Create a self-contained interactive checklist report."""
    pg = snapshot.get("postgres") or {}
    server = pg.get("server") or {}
    name = cluster_name(snapshot)
    collection = snapshot.get("collection") or {}
    host_evidence = str(collection.get("hosttype") or "legacy snapshot")
    if collection.get("ssh_host"):
        host_evidence += f"/{collection['ssh_host']}"

    def esc(value: Any) -> str:
        return html_lib.escape(str(value), quote=True)

    recommendations = [item for item in report["findings"] if item["status"] in {"fail", "warn"} or (item.get("recommendation") and item["status"] in {"info", "unknown"})]
    report_key = f"pg-health-rank:{name}:{snapshot.get('collected_at','unknown')}"
    report_key_json = json.dumps(report_key).replace("</", "<\\/")
    fact_cards = "".join(
        f'<article class="fact-card"><span>{esc(label)}</span><strong>{esc(value)}</strong><small>{esc(detail)}</small></article>'
        for label, value, detail in report_facts(snapshot)
    )
    scope_score_sections = []
    for scope, label in SCOPE_LABELS.items():
        cards = []
        for category, value in report["scope_category_scores"][scope].items():
            score_text = "N/A" if value["score"] is None else f'{value["score"]}/{value["maximum"]}'
            cards.append(f'<a class="score-card" href="#{esc(scope)}-{esc(category)}"><span>{esc(category.title())}</span><strong>{esc(score_text)}</strong><small>{value["evaluated_checks"]} checks</small></a>')
        scope_score_sections.append(f'<div class="scope-scores"><h2>{esc(label)}</h2><div class="scores">{"".join(cards)}</div></div>')
    recommendation_sections = []
    for scope, scope_label in SCOPE_LABELS.items():
        scope_groups = []
        for category in CATEGORY_WEIGHTS:
            cards = []
            for item in recommendations:
                if item["scope"] != scope or item["category"] != category:
                    continue
                ref = f'<a href="{esc(item["reference"])}" target="_blank" rel="noopener">Reference</a>' if item.get("reference") else ""
                cards.append(
                    f'<article class="recommendation {esc(item["status"])}" data-status="{esc(item["status"])}">'
                    f'<label><input type="checkbox" class="action-check" data-action-id="{esc(scope)}-{esc(item["id"])}">'
                    f'<span class="checkmark" aria-hidden="true"></span><span class="action-body">'
                    f'<span class="tag">{esc(item["status"].upper())}</span>'
                    f'<strong>{esc(item["title"])}</strong>'
                    f'<span class="action-text">{esc(item["recommendation"])}</span>'
                    f'<small>Evidence: {esc(item["evidence"])} {ref}</small>'
                    f'<span class="verify"><b>Read-only verification ({esc(item.get("verification_type","command"))})</b><code>{esc(item.get("verification_command",""))}</code></span>'
                    f'</span></label></article>'
                )
            if cards:
                scope_groups.append(f'<div class="category-group"><h4>{esc(category.title())}</h4>{"".join(cards)}</div>')
        if scope_groups:
            recommendation_sections.append(f'<div class="scope-group"><h3>{esc(scope_label)}</h3>{"".join(scope_groups)}</div>')
    if not recommendation_sections:
        recommendation_sections.append('<p class="empty">No immediate actions from the collected evidence.</p>')

    finding_sections = []
    for scope, scope_label in SCOPE_LABELS.items():
        category_sections = []
        for category in CATEGORY_WEIGHTS:
            rows = []
            for item in report["findings"]:
                if item["scope"] != scope or item["category"] != category:
                    continue
                rows.append(
                    f'<tr><td><span class="tag {esc(item["status"])}">{esc(item["status"].upper())}</span></td>'
                    f'<td>{esc(item["title"])}</td><td>{esc(item["evidence"])}</td><td>{esc(item.get("recommendation", ""))}</td>'
                    f'<td><b>{esc(item.get("verification_type","Command"))}</b><code class="table-command">{esc(item.get("verification_command",""))}</code></td></tr>'
                )
            body = (f'<div class="table-wrap"><table><thead><tr><th>Status</th><th>Finding</th><th>Evidence</th><th>Recommendation</th><th>Read-only verification</th></tr></thead><tbody>{"".join(rows)}</tbody></table></div>' if rows else '<p class="subtle">No applicable evidence was evaluated for this category.</p>')
            category_sections.append(f'<div class="category-group anchor-target" id="{esc(scope)}-{esc(category)}"><h4>{esc(category.title())}</h4>{body}</div>')
        finding_sections.append(f'<div class="scope-group"><h3>{esc(scope_label)}</h3>{"".join(category_sections)}</div>')
    warning_items = "".join(f"<li>{esc(value)}</li>" for value in report["collection_warnings"]) or "<li>None</li>"
    external_items = "".join(
        f'<li><strong>{esc(item["id"].replace("_", " ").title())}</strong> - {esc(item["reason"])} '
        f'<em>Required: {esc(item["required_evidence"])}</em></li>'
        for item in report["external_controls"]
    )
    source_items = "".join(f'<li><a href="{esc(url)}">{esc(name.replace("_", " ").title())}</a></li>' for name, url in DOCS.items())
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(name)} health report</title>
<style>
:root{{--ink:#182230;--muted:#667085;--line:#e4e7ec;--panel:#fff;--bg:#f4f7fb;--blue:#175cd3;--green:#067647;--amber:#b54708;--red:#b42318;--violet:#5925dc}}
*{{box-sizing:border-box}} body{{margin:0;background:var(--bg);color:var(--ink);font:14px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}}
.page{{max-width:1120px;margin:32px auto;padding:0 24px 64px}} header{{padding:30px;border-radius:18px;background:linear-gradient(135deg,#102a56,#175cd3);color:#fff;box-shadow:0 14px 35px #102a5626}}
.eyebrow{{font-size:12px;text-transform:uppercase;letter-spacing:.12em;opacity:.78}} h1{{margin:6px 0 10px;font-size:30px;line-height:1.2}} .meta{{opacity:.85}} .hero{{display:flex;gap:24px;align-items:center;justify-content:space-between}}
.grade{{min-width:140px;text-align:center;padding:14px 20px;border-radius:14px;background:#ffffff18;border:1px solid #ffffff30}} .grade strong{{display:block;font-size:42px;line-height:1}} .grade span{{font-size:13px}}
.facts{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:18px 0 4px}} .fact-card{{min-width:0;padding:17px 18px;background:linear-gradient(180deg,#fff,#f9fbff);border:1px solid var(--line);border-radius:14px;box-shadow:0 4px 14px #1018280a}} .fact-card span,.fact-card small{{display:block;color:var(--muted)}} .fact-card strong{{display:block;margin:4px 0;font-size:20px;line-height:1.25;overflow-wrap:anywhere}} .fact-card small{{font-size:12px}}
.scope-scores{{margin-top:22px}} .scope-scores>h2{{margin:0 0 8px}} .scores{{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:0 0 18px}} .score-card{{display:grid;grid-template-columns:1fr auto;gap:2px 10px;padding:15px 18px;background:var(--panel);color:var(--ink);text-decoration:none;border:1px solid var(--line);border-radius:12px;box-shadow:0 3px 10px #1018280a;transition:transform .15s,box-shadow .15s,border-color .15s}} .score-card:hover{{transform:translateY(-2px);border-color:#84adff;box-shadow:0 7px 18px #10182814}} .score-card span{{color:var(--muted)}} .score-card strong{{font-size:18px}} .score-card small{{grid-column:1/-1;color:var(--muted)}}
section{{margin-top:24px;padding:24px;background:var(--panel);border:1px solid var(--line);border-radius:16px}} h2{{margin:0 0 16px;font-size:20px}} h3{{margin:20px 0 8px}} .subtle{{color:var(--muted)}}
.progress-wrap{{display:flex;align-items:center;gap:12px;margin:8px 0 20px}} .progress{{height:10px;flex:1;border-radius:10px;background:#eaecf0;overflow:hidden}} .progress>span{{display:block;height:100%;width:0;background:var(--green);transition:width .2s}} #progressText{{min-width:92px;text-align:right;color:var(--muted)}}
.recommendations{{display:grid;gap:18px}} .scope-group{{display:grid;gap:12px;margin-top:8px}} .scope-group>h3{{padding:9px 12px;border-radius:8px;background:#eef4ff;color:#1849a9}} .category-group{{display:grid;gap:10px}} .category-group>h4{{margin:6px 0 0;padding-bottom:6px;border-bottom:1px solid var(--line)}} .anchor-target{{scroll-margin-top:18px}} .recommendation{{border:1px solid var(--line);border-left:5px solid var(--amber);border-radius:10px;background:#fff}} .recommendation.fail{{border-left-color:var(--red)}} .recommendation.info{{border-left-color:var(--blue)}} .recommendation.unknown{{border-left-color:var(--violet)}}
.recommendation label{{display:flex;gap:13px;padding:15px;cursor:pointer}} .action-check{{position:absolute;opacity:0}} .checkmark{{flex:none;width:22px;height:22px;border:2px solid #98a2b3;border-radius:6px;margin-top:1px;position:relative}} .action-check:checked+.checkmark{{background:var(--green);border-color:var(--green)}} .action-check:checked+.checkmark:after{{content:"";position:absolute;left:6px;top:2px;width:6px;height:11px;border:solid #fff;border-width:0 2px 2px 0;transform:rotate(45deg)}} .action-check:checked~.action-body{{opacity:.58;text-decoration-color:#98a2b3}} .action-body{{display:grid;grid-template-columns:auto 1fr;gap:3px 9px;flex:1}} .action-body strong{{align-self:center}} .action-text,.action-body small,.verify{{grid-column:1/-1}} .action-body small{{color:var(--muted)}} .verify{{display:grid;gap:5px;margin-top:7px;padding:9px 11px;border-radius:8px;background:#f2f4f7}} .verify code,.table-command{{display:block;margin-top:4px;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;color:#344054}}
.tag{{display:inline-block;padding:2px 7px;border-radius:20px;background:#fef0c7;color:#93370d;font-size:11px;font-weight:700;letter-spacing:.03em}} .tag.fail{{background:#fee4e2;color:#912018}} .tag.pass{{background:#dcfae6;color:#05603a}} .tag.info{{background:#d1e9ff;color:#1849a9}} .tag.unknown{{background:#ebe9fe;color:#3e1c96}}
.toolbar{{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}} button{{border:1px solid #d0d5dd;background:#fff;padding:8px 12px;border-radius:8px;cursor:pointer;color:var(--ink)}} button.primary{{background:var(--blue);color:#fff;border-color:var(--blue)}}
.table-wrap{{overflow:auto}} table{{width:100%;border-collapse:collapse}} th,td{{padding:10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}} th{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}} ul{{padding-left:20px}} a{{color:var(--blue)}} footer{{padding:22px 4px;color:var(--muted);font-size:12px}}
html{{scroll-behavior:smooth}} @media(max-width:900px){{.facts{{grid-template-columns:1fr 1fr}}}} @media(max-width:760px){{.scores{{grid-template-columns:1fr 1fr}}.hero{{align-items:flex-start;flex-direction:column}}.grade{{text-align:left}}}} @media(max-width:480px){{.facts,.scores{{grid-template-columns:1fr}}}}
@media print{{@page{{size:A4;margin:14mm}} body{{background:#fff;font-size:10pt}} .page{{max-width:none;margin:0;padding:0}} header{{box-shadow:none;print-color-adjust:exact;-webkit-print-color-adjust:exact}} .toolbar{{display:none}} section{{break-inside:auto;border-color:#ccc;padding:14px;margin-top:14px}} .recommendation,.fact-card{{break-inside:avoid}} .facts,.scores{{gap:6px}} .fact-card,.score-card{{box-shadow:none;padding:9px}} a{{color:inherit;text-decoration:none}} footer{{padding-bottom:0}}}}
</style></head><body><main class="page">
<header><div class="hero"><div><div class="eyebrow">PostgreSQL health assessment</div><h1>{esc(name)}</h1><div class="meta">Database {esc(server.get('database','unknown'))} &middot; {esc(environment_label(server))} &middot; PostgreSQL {esc(server.get('server_version','unknown'))} &middot; Host evidence {esc(host_evidence)} &middot; Collected {esc(snapshot.get('collected_at','unknown'))} &middot; Profile {esc(report['profile'])} &middot; HA required {esc(report['require_ha'])}</div></div><div class="grade"><strong>{esc(report['rank'])}</strong><span>{report['score']}/100 &middot; {report['confidence_percent']}% confidence</span></div></div></header>
<div class="facts" aria-label="Database and host overview">{fact_cards}</div>
{''.join(scope_score_sections)}
<section><h2>Action checklist by source and category</h2><p class="subtle">Check an item after it is completed and verified. Progress is saved in this browser for this report. Verification commands are read-only suggestions displayed by the tool; they are never executed automatically.</p><div class="toolbar"><button class="primary" onclick="window.print()">Print / Save PDF</button><button onclick="setAll(false)">Clear checks</button><button onclick="exportProgress()">Export progress</button></div><div class="progress-wrap"><div class="progress"><span id="progressBar"></span></div><span id="progressText">0 completed</span></div><div class="recommendations">{''.join(recommendation_sections)}</div></section>
<section><h2>Collected evidence by source and category</h2><p class="subtle">The scorecards above link directly to these evidence tables. N/A means no applicable check was evaluated.</p>{''.join(finding_sections)}</section>
<section><h2>Collection limitations</h2><ul>{warning_items}</ul><h3>External or historical evidence</h3><ul>{external_items}</ul></section>
<section><h2>Baseline sources</h2><ul>{source_items}</ul><p class="subtle">{esc(report['disclaimer'])}</p></section>
<footer>Generated by pg-health-rank {VERSION}. Checklist state is browser-local and is not written back to PostgreSQL.</footer>
</main><script>
const reportKey={report_key_json}; const boxes=[...document.querySelectorAll('.action-check')];
function loadState(){{try{{return JSON.parse(localStorage.getItem(reportKey)||'{{}}')}}catch(e){{return {{}}}}}}
function saveState(){{const state={{}};boxes.forEach(b=>state[b.dataset.actionId]=b.checked);try{{localStorage.setItem(reportKey,JSON.stringify(state))}}catch(e){{}} updateProgress()}}
function updateProgress(){{const done=boxes.filter(b=>b.checked).length,total=boxes.length,pct=total?Math.round(done*100/total):100;document.getElementById('progressBar').style.width=pct+'%';document.getElementById('progressText').textContent=done+' / '+total+' completed'}}
function setAll(value){{boxes.forEach(b=>b.checked=value);saveState()}}
function exportProgress(){{const data={{report:reportKey,exportedAt:new Date().toISOString(),actions:boxes.map(b=>({{id:b.dataset.actionId,completed:b.checked}}))}};const blob=new Blob([JSON.stringify(data,null,2)],{{type:'application/json'}});const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='pg-health-progress.json';a.click();URL.revokeObjectURL(a.href)}}
const saved=loadState(); boxes.forEach(b=>{{b.checked=Boolean(saved[b.dataset.actionId]);b.addEventListener('change',saveState)}});updateProgress();
</script></body></html>"""


def _find_chromium() -> Optional[str]:
    candidates = [
        shutil.which("google-chrome"), shutil.which("chromium"), shutil.which("chromium-browser"),
        "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
        "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    ]
    return next((path for path in candidates if path and Path(path).exists()), None)


def html_to_pdf(html_text: str, output: str) -> None:
    if output == "-":
        raise RuntimeError("PDF output requires a file path; use --output report.pdf")
    browser = _find_chromium()
    if not browser:
        raise RuntimeError("Chrome/Chromium was not found; create HTML and use its Print / Save PDF button")
    output_path = str(Path(output).resolve())
    with tempfile.TemporaryDirectory(prefix="pg-health-rank-") as directory:
        html_path = Path(directory) / "report.html"
        html_path.write_text(html_text, encoding="utf-8")
        proc = subprocess.run([
            browser, "--headless=new", "--disable-gpu", "--print-to-pdf-no-header",
            f"--print-to-pdf={output_path}", "--virtual-time-budget=1000", html_path.as_uri(),
        ], text=True, capture_output=True, timeout=60, check=False)
        if proc.returncode or not Path(output_path).exists():
            message = proc.stderr.strip().splitlines()[-1] if proc.stderr.strip() else "browser PDF export failed"
            raise RuntimeError(message)


def reportlab_to_pdf(snapshot: Dict[str, Any], report: Dict[str, Any], output: str) -> None:
    """Static PDF fallback. ReportLab is an optional dependency."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError as exc:
        raise RuntimeError("ReportLab is unavailable; install the PDF extra with: pip install '.[pdf]'") from exc

    if output == "-":
        raise RuntimeError("PDF output requires a file path; use --output report.pdf")
    server = (snapshot.get("postgres") or {}).get("server") or {}
    name = cluster_name(snapshot)
    collection = snapshot.get("collection") or {}
    host_evidence = str(collection.get("hosttype") or "legacy snapshot")
    if collection.get("ssh_host"):
        host_evidence += f"/{collection['ssh_host']}"
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="ReportTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=26, textColor=colors.HexColor("#102A56"), spaceAfter=5 * mm))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=14, leading=18, textColor=colors.HexColor("#182230"), spaceBefore=5 * mm, spaceAfter=3 * mm))
    styles.add(ParagraphStyle(name="Small", parent=styles["BodyText"], fontSize=8, leading=11, textColor=colors.HexColor("#667085")))
    styles.add(ParagraphStyle(name="Action", parent=styles["BodyText"], fontSize=9, leading=13, spaceAfter=2 * mm))
    styles.add(ParagraphStyle(name="CategoryCell", parent=styles["Heading4"], fontSize=10, leading=12, spaceBefore=0, spaceAfter=1 * mm))

    def safe(value: Any) -> str:
        text = str(value).translate(str.maketrans({
            "\u2013": "-", "\u2014": "-", "\u2018": "'", "\u2019": "'", "\u201c": '"', "\u201d": '"',
            "\u00d7": "x", "\u2265": ">=", "\u2264": "<=", "\u00a0": " ", "\u2026": "...",
        }))
        return html_lib.escape(text)

    def footer(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.HexColor("#667085"))
        canvas.drawString(18 * mm, 10 * mm, f"pg-health-rank {VERSION}")
        canvas.drawRightString(192 * mm, 10 * mm, f"Page {document.page}")
        canvas.restoreState()

    document = SimpleDocTemplate(str(Path(output).resolve()), pagesize=A4, rightMargin=18 * mm, leftMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title=f"{name} health report")
    story: List[Any] = [
        Paragraph(f"{safe(name)} health report", styles["ReportTitle"]),
        Paragraph(f"Database <b>{safe(server.get('database','unknown'))}</b> - {safe(environment_label(server))} - PostgreSQL {safe(server.get('server_version','unknown'))}<br/>Host evidence {safe(host_evidence)} - Collected {safe(snapshot.get('collected_at','unknown'))} - Profile {safe(report['profile'])} - HA required {safe(report['require_ha'])}", styles["BodyText"]),
        Spacer(1, 4 * mm),
    ]
    grade = Table([[Paragraph(f"<b>Grade {safe(report['rank'])}</b>", styles["Heading2"]), Paragraph(f"<b>{report['score']}/100</b><br/>{report['confidence_percent']}% evidence confidence", styles["BodyText"])]], colWidths=[75 * mm, 75 * mm])
    grade.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#EAF2FF")), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#B2CCFF")), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    fact_cells = [
        Paragraph(f"<font color='#667085'>{safe(label)}</font><br/><b>{safe(value)}</b><br/><font size='7' color='#667085'>{safe(detail)}</font>", styles["BodyText"])
        for label, value, detail in report_facts(snapshot)
    ]
    fact_rows = [fact_cells[index:index + 4] for index in range(0, len(fact_cells), 4)]
    if fact_rows and len(fact_rows[-1]) < 4:
        fact_rows[-1].extend([""] * (4 - len(fact_rows[-1])))
    facts = Table(fact_rows, colWidths=[37.5 * mm] * 4)
    facts.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F8FAFC")), ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#D0D5DD")), ("INNERGRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#E4E7EC")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
    story += [grade, Spacer(1, 3 * mm), facts, Paragraph("Scores by source", styles["Section"])]
    for scope, scope_label in SCOPE_LABELS.items():
        story.append(Paragraph(scope_label, styles["Heading3"]))
        category_data = [[Paragraph("Category", styles["Small"]), Paragraph("Score", styles["Small"]), Paragraph("Checks", styles["Small"])]]
        for name, value in report["scope_category_scores"][scope].items():
            score_text = "N/A" if value["score"] is None else f"{value['score']}/{value['maximum']}"
            category_data.append([safe(name.title()), score_text, str(value["evaluated_checks"])])
        category_table = Table(category_data, colWidths=[105 * mm, 25 * mm, 20 * mm], repeatRows=1)
        category_table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F2F4F7")), ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#D0D5DD")), ("ALIGN", (1, 1), (-1, -1), "RIGHT"), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5)]))
        story += [category_table, Spacer(1, 2 * mm)]
    story += [Paragraph("Action checklist by source and category", styles["Section"]), Paragraph("Mark an item only after the change and its outcome have been verified. Commands below are read-only suggestions; the tool never executes them automatically.", styles["Small"]), Spacer(1, 2 * mm)]
    recommendations = [item for item in report["findings"] if item["status"] in {"fail", "warn"} or (item.get("recommendation") and item["status"] in {"info", "unknown"})]
    number = 1
    for scope, scope_label in SCOPE_LABELS.items():
        scope_items = [item for item in recommendations if item["scope"] == scope]
        if not scope_items:
            continue
        story.append(Paragraph(scope_label, styles["Heading3"]))
        for category in CATEGORY_WEIGHTS:
            items = [item for item in scope_items if item["category"] == category]
            if not items:
                continue
            action_blocks = []
            for item in items:
                action = Paragraph(f"[ ]&nbsp; <b>{number}. [{safe(item['status'].upper())}] {safe(item['title'])}</b><br/>{safe(item['recommendation'])}<br/><font color='#667085'>Evidence: {safe(item['evidence'])}</font><br/><b>Read-only verification ({safe(item.get('verification_type','command'))}):</b> <font name='Courier' size='7'>{safe(item.get('verification_command',''))}</font>", styles["Action"])
                number += 1
                block = Table([[action]], colWidths=[150 * mm])
                block.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, colors.HexColor("#D0D5DD")), ("BACKGROUND", (0, 0), (-1, -1), colors.white), ("LEFTPADDING", (0, 0), (-1, -1), 8), ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 7)]))
                action_blocks.append(block)
            story += [KeepTogether([Paragraph(category.title(), styles["Heading4"]), action_blocks[0]]), Spacer(1, 2 * mm)]
            for block in action_blocks[1:]:
                story += [KeepTogether(block), Spacer(1, 2 * mm)]
    story += [Paragraph("Findings by source and category", styles["Section"])]
    for scope_index, (scope, scope_label) in enumerate(SCOPE_LABELS.items()):
        if scope_index:
            story.append(PageBreak())
        story.append(Paragraph(scope_label, styles["Heading3"]))
        for category in CATEGORY_WEIGHTS:
            items = [item for item in report["findings"] if item["scope"] == scope and item["category"] == category]
            if not items:
                continue
            if category == "operations" and len(items) >= 10:
                story.append(PageBreak())
            compact_category = len(items) <= 6 or (category == "operations" and len(items) <= 12)
            findings_data = []
            if compact_category:
                findings_data.append([Paragraph(category.title(), styles["CategoryCell"]), ""])
            header_row = len(findings_data)
            findings_data.append([Paragraph("Status", styles["Small"]), Paragraph("Finding and evidence", styles["Small"])])
            for item in items:
                findings_data.append([safe(item["status"].upper()), Paragraph(f"<b>{safe(item['title'])}</b><br/><font color='#667085'>{safe(item['evidence'])}</font>", styles["Small"])])
            findings_table = Table(findings_data, colWidths=[25 * mm, 125 * mm], repeatRows=0 if compact_category else 1)
            table_styles = [("BACKGROUND", (0, header_row), (-1, header_row), colors.HexColor("#F2F4F7")), ("GRID", (0, header_row), (-1, -1), 0.3, colors.HexColor("#D0D5DD")), ("VALIGN", (0, 0), (-1, -1), "TOP"), ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
            if compact_category:
                table_styles += [("SPAN", (0, 0), (-1, 0)), ("LEFTPADDING", (0, 0), (-1, 0), 0)]
            findings_table.setStyle(TableStyle(table_styles))
            if compact_category:
                story += [KeepTogether(findings_table), Spacer(1, 2 * mm)]
            else:
                story += [Paragraph(category.title(), styles["Heading4"]), findings_table, Spacer(1, 2 * mm)]
    story += [Paragraph("Controls requiring external evidence", styles["Section"])]
    for item in report["external_controls"]:
        story.append(Paragraph(f"<b>{safe(item['id'].replace('_',' ').title())}</b> - {safe(item['reason'])} Required: {safe(item['required_evidence'])}", styles["Small"]))
        story.append(Spacer(1, 1.5 * mm))
    story += [Paragraph("Baseline sources", styles["Section"])]
    source_lines = [f"- <link href='{safe(url)}'>{safe(name.replace('_',' ').title())}</link>: {safe(url)}" for name, url in DOCS.items()]
    story.append(Paragraph("<br/>".join(source_lines), styles["Small"]))
    story += [Spacer(1, 3 * mm), Paragraph(safe(report["disclaimer"]), styles["Small"])]
    document.build(story, onFirstPage=footer, onLaterPages=footer)


def compare_snapshots(paths: List[str], profile: str, require_pitr: bool, require_ha: bool = False) -> List[Dict[str, Any]]:
    ranked: List[Dict[str, Any]] = []
    for path in paths:
        snapshot = load_json(path)
        report = assess(snapshot, profile, require_pitr, require_ha)
        server = (snapshot.get("postgres") or {}).get("server") or {}
        ranked.append({
            "snapshot": path,
            "database": server.get("database") or Path(path).stem,
            "server_version": server.get("server_version"),
            "score": report["score"],
            "rank": report["rank"],
            "confidence_percent": report["confidence_percent"],
            "category_scores": report["category_scores"],
            "summary": report["summary"],
        })
    ranked.sort(key=lambda row: (-row["score"], -row["confidence_percent"], str(row["database"]), row["snapshot"]))
    for position, row in enumerate(ranked, 1):
        row["position"] = position
    return ranked


def comparison_markdown(rows: List[Dict[str, Any]], profile: str, require_pitr: bool, require_ha: bool = False) -> str:
    lines = [
        "# PostgreSQL health ranking",
        "",
        f"Profile: `{profile}`; PITR required: `{require_pitr}`; HA required: `{require_ha}`",
        "",
        "| Position | Database | Version | Grade | Score | Confidence | Reliability | Security | Resources | Operations | Snapshot |",
        "|---:|---|---|:---:|---:|---:|---:|---:|---:|---:|---|",
    ]
    for row in rows:
        cats = row["category_scores"]
        values = [
            row["position"], row["database"], row["server_version"] or "unknown", row["rank"],
            row["score"], f"{row['confidence_percent']}%",
            f"{cats['reliability']['score']}/{cats['reliability']['maximum']}",
            f"{cats['security']['score']}/{cats['security']['maximum']}",
            f"{cats['resources']['score']}/{cats['resources']['maximum']}",
            f"{cats['operations']['score']}/{cats['operations']['maximum']}", row["snapshot"],
        ]
        lines.append("| " + " | ".join(str(v).replace("|", "\\|") for v in values) + " |")
    lines += ["", "Scores with low confidence are provisional; inspect each database's detailed assessment before acting.", ""]
    return "\n".join(lines)


def table_growth(old_snapshot: Dict[str, Any], new_snapshot: Dict[str, Any]) -> List[Dict[str, Any]]:
    def size_map(snapshot: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
        metrics = ((snapshot.get("postgres") or {}).get("metrics") or {})
        return {
            f"{row.get('schema_name')}.{row.get('table_name')}": row
            for row in (metrics.get("table_sizes") or [])
            if row.get("schema_name") and row.get("table_name")
        }

    old_tables = size_map(old_snapshot)
    new_tables = size_map(new_snapshot)
    rows: List[Dict[str, Any]] = []
    for name in sorted(set(old_tables) | set(new_tables)):
        old_row = old_tables.get(name) or {}
        new_row = new_tables.get(name) or {}
        old_bytes = _int(old_row.get("total_bytes"), 0) or 0
        new_bytes = _int(new_row.get("total_bytes"), 0) or 0
        delta = new_bytes - old_bytes
        growth_percent = None if old_bytes == 0 else round(100 * delta / old_bytes, 2)
        state = "new" if name not in old_tables else ("removed" if name not in new_tables else "existing")
        recommendation = ""
        partitioned = bool(new_row.get("is_partition") or new_row.get("parent_table") or new_row.get("relkind") == "p")
        if state != "removed" and not partitioned and new_bytes >= 100 * 1024**3 and (delta >= 20 * 1024**3 or (growth_percent is not None and growth_percent >= 20)):
            recommendation = "Evaluate partitioning if pruning, retention, bulk loading, or maintenance isolation matches the workload; size alone is insufficient."
        elif state != "removed" and delta >= 20 * 1024**3:
            recommendation = "Review storage capacity, index growth, retention, and the queries or ingestion responsible for growth."
        rows.append({
            "table": name,
            "state": state,
            "old_total_bytes": old_bytes,
            "new_total_bytes": new_bytes,
            "delta_bytes": delta,
            "growth_percent": growth_percent,
            "is_partitioned": partitioned,
            "recommendation": recommendation,
        })
    rows.sort(key=lambda row: (-row["delta_bytes"], -row["new_total_bytes"], row["table"]))
    return rows


def growth_markdown(old_snapshot: Dict[str, Any], new_snapshot: Dict[str, Any], rows: List[Dict[str, Any]]) -> str:
    old_time = old_snapshot.get("collected_at", "unknown")
    new_time = new_snapshot.get("collected_at", "unknown")
    lines = [
        "# PostgreSQL table growth",
        "",
        f"From `{old_time}` to `{new_time}`",
        "",
        "| Table | State | Previous | Current | Change | Growth | Partitioned | Recommendation |",
        "|---|---|---:|---:|---:|---:|:---:|---|",
    ]
    for row in rows:
        growth = "n/a" if row["growth_percent"] is None else f"{row['growth_percent']:+.1f}%"
        values = [
            row["table"], row["state"], human_bytes(row["old_total_bytes"]), human_bytes(row["new_total_bytes"]),
            human_bytes(row["delta_bytes"]), growth, "yes" if row["is_partitioned"] else "no", row["recommendation"],
        ]
        lines.append("| " + " | ".join(str(value).replace("|", "\\|") for value in values) + " |")
    lines += ["", "Partitioning recommendations are candidates for investigation, not automatic prescriptions. Validate partition keys, pruning, uniqueness constraints, foreign keys, and operational complexity.", ""]
    return "\n".join(lines)


def write_json(path: str, value: Any) -> None:
    text = json.dumps(value, indent=2, sort_keys=True, default=str) + "\n"
    if path == "-":
        sys.stdout.write(text)
    else:
        Path(path).write_text(text, encoding="utf-8")


def load_json(path: str) -> Dict[str, Any]:
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="pg-health-rank", description="Collect and rank PostgreSQL/Linux health without changing either system.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)
    collect = sub.add_parser("collect", help="collect a JSON snapshot using psql")
    collect.add_argument("--clustername", "--cluster-name", required=True, help="server, cluster, or managed-instance name shown in reports")
    collect.add_argument("--hosttype", choices=("local", "remote-host"), required=True, help="local: running on DB node; remote-host: collect DB-node host evidence over SSH")
    collect.add_argument("--ssh-host", help="database node SSH hostname or SSH config alias")
    collect.add_argument("--ssh-user", help="SSH login used for remote host evidence")
    collect.add_argument("--ssh-sudo", action="store_true", help="run the remote read-only helper with non-interactive sudo -n")
    collect.add_argument("--dsn", default=os.environ.get("DATABASE_URL", ""), help="libpq DSN/URI; prefer PG* env vars or .pgpass for secrets")
    collect.add_argument("--output", "-o", default="snapshot.json")
    collect.add_argument("--no-os", action="store_true", help="skip local host metrics (use this for a remote DB)")
    collect.add_argument("--timeout", type=int, default=15, help="timeout per SQL collection query")
    assess_p = sub.add_parser("assess", help="score a saved snapshot")
    assess_p.add_argument("snapshot")
    assess_p.add_argument("--clustername", "--cluster-name", help="override the cluster name stored in the snapshot")
    assess_p.add_argument("--profile", choices=("dedicated", "shared"), default="dedicated")
    assess_p.add_argument("--require-pitr", action="store_true")
    assess_p.add_argument("--require-ha", action="store_true", help="require a currently streaming primary/standby replication signal")
    assess_p.add_argument("--format", choices=("html", "pdf", "markdown", "json"), default="html")
    assess_p.add_argument("--output", "-o", default="-")
    run = sub.add_parser("run", help="collect and immediately assess")
    run.add_argument("--clustername", "--cluster-name", required=True, help="server, cluster, or managed-instance name shown in reports")
    run.add_argument("--hosttype", choices=("local", "remote-host"), required=True, help="local: running on DB node; remote-host: collect DB-node host evidence over SSH")
    run.add_argument("--ssh-host", help="database node SSH hostname or SSH config alias")
    run.add_argument("--ssh-user", help="SSH login used for remote host evidence")
    run.add_argument("--ssh-sudo", action="store_true", help="run the remote read-only helper with non-interactive sudo -n")
    run.add_argument("--dsn", default=os.environ.get("DATABASE_URL", ""))
    run.add_argument("--profile", choices=("dedicated", "shared"), default="dedicated")
    run.add_argument("--require-pitr", action="store_true")
    run.add_argument("--require-ha", action="store_true", help="require a currently streaming primary/standby replication signal")
    run.add_argument("--no-os", action="store_true")
    run.add_argument("--timeout", type=int, default=15)
    run.add_argument("--snapshot-out", help="also retain the raw snapshot JSON")
    run.add_argument("--format", choices=("html", "pdf", "markdown", "json"), default="html")
    run.add_argument("--output", "-o", default="-")
    compare = sub.add_parser("compare", help="rank two or more saved snapshots")
    compare.add_argument("snapshots", nargs="+", help="snapshot JSON files")
    compare.add_argument("--profile", choices=("dedicated", "shared"), default="dedicated")
    compare.add_argument("--require-pitr", action="store_true")
    compare.add_argument("--require-ha", action="store_true")
    compare.add_argument("--format", choices=("markdown", "json"), default="markdown")
    compare.add_argument("--output", "-o", default="-")
    growth = sub.add_parser("growth", help="compare table sizes between an older and newer snapshot")
    growth.add_argument("old_snapshot")
    growth.add_argument("new_snapshot")
    growth.add_argument("--format", choices=("markdown", "json"), default="markdown")
    growth.add_argument("--output", "-o", default="-")
    return parser


def emit_assessment(snapshot: Dict[str, Any], args: argparse.Namespace) -> None:
    report = assess(snapshot, args.profile, args.require_pitr, args.require_ha)
    if args.format == "json":
        output: Any = report
        if args.output == "-":
            write_json("-", output)
        else:
            write_json(args.output, output)
    elif args.format == "markdown":
        text = markdown_report(snapshot, report)
        if args.output == "-":
            print(text)
        else:
            Path(args.output).write_text(text, encoding="utf-8")
    else:
        text = html_report(snapshot, report)
        if args.format == "pdf":
            try:
                html_to_pdf(text, args.output)
            except RuntimeError as browser_error:
                try:
                    reportlab_to_pdf(snapshot, report, args.output)
                except RuntimeError as reportlab_error:
                    raise RuntimeError(f"PDF export failed ({browser_error}); fallback failed ({reportlab_error})") from reportlab_error
        elif args.output == "-":
            print(text)
        else:
            Path(args.output).write_text(text, encoding="utf-8")


def _run_remote_os_helper(argv: List[str]) -> int:
    if len(argv) != 3 or argv[1] != "--payload":
        raise RuntimeError("invalid remote collector invocation")
    try:
        payload = json.loads(base64.urlsafe_b64decode(argv[2].encode("ascii")).decode("utf-8"))
    except (ValueError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"invalid remote collector payload: {exc}") from exc
    write_json("-", collect_os(payload.get("data_dir"), payload.get("settings") or {}))
    return 0


def _validate_host_arguments(args: argparse.Namespace) -> None:
    if args.hosttype == "remote-host":
        if not args.ssh_host or not args.ssh_user:
            raise RuntimeError("--hosttype remote-host requires --ssh-host and --ssh-user")
    elif args.ssh_host or args.ssh_user or args.ssh_sudo:
        raise RuntimeError("--ssh-host, --ssh-user, and --ssh-sudo require --hosttype remote-host")


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    try:
        if raw_argv and raw_argv[0] == "__remote-os":
            return _run_remote_os_helper(raw_argv)
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"pg-health-rank: error: {exc}", file=sys.stderr)
        return 2
    args = build_parser().parse_args(raw_argv)
    try:
        if args.command == "collect":
            _validate_host_arguments(args)
            if shutil.which("psql") is None:
                raise RuntimeError("psql was not found in PATH")
            snapshot = collect_snapshot(args.dsn, not args.no_os, args.timeout, args.clustername, args.hosttype, args.ssh_host, args.ssh_user, args.ssh_sudo)
            write_json(args.output, snapshot)
        elif args.command == "assess":
            snapshot = load_json(args.snapshot)
            if args.clustername:
                snapshot["cluster_name"] = args.clustername
            emit_assessment(snapshot, args)
        elif args.command == "run":
            _validate_host_arguments(args)
            if shutil.which("psql") is None:
                raise RuntimeError("psql was not found in PATH")
            snapshot = collect_snapshot(args.dsn, not args.no_os, args.timeout, args.clustername, args.hosttype, args.ssh_host, args.ssh_user, args.ssh_sudo)
            if args.snapshot_out:
                write_json(args.snapshot_out, snapshot)
            emit_assessment(snapshot, args)
        elif args.command == "compare":
            rows = compare_snapshots(args.snapshots, args.profile, args.require_pitr, args.require_ha)
            if args.format == "json":
                write_json(args.output, rows)
            else:
                text = comparison_markdown(rows, args.profile, args.require_pitr, args.require_ha)
                if args.output == "-":
                    print(text)
                else:
                    Path(args.output).write_text(text, encoding="utf-8")
        elif args.command == "growth":
            old_snapshot = load_json(args.old_snapshot)
            new_snapshot = load_json(args.new_snapshot)
            rows = table_growth(old_snapshot, new_snapshot)
            if args.format == "json":
                write_json(args.output, rows)
            else:
                text = growth_markdown(old_snapshot, new_snapshot, rows)
                if args.output == "-":
                    print(text)
                else:
                    Path(args.output).write_text(text, encoding="utf-8")
        return 0
    except (OSError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"pg-health-rank: error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

