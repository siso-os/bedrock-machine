# Single-box client production profile

This profile defines the four host guardrails for a single-box client PostgreSQL
installation: read-only pre-flight planning, out-of-band full-disk alerts,
systemd cgroup isolation walls, and weekly throwaway restore drills. See
[ARCHITECTURE.md](ARCHITECTURE.md) and [POSTGRESQL.md](POSTGRESQL.md) for the
core invariants and recovery/switch protocol.

## 1. Read-only `pg-plan` pre-flight

Run [siso-pg-plan](../bin/siso-pg-plan) before switching releases or running
heavy maintenance. All queries execute via [planner.py](../core/disk_os/pg_plan/planner.py)
with `default_transaction_read_only=on`, no password prompts, and zero side
effects on the database.

```sh
bin/siso-pg-plan plan \
  --socket "$SOCKET" --user "$OPERATOR" --database app \
  --target-dir "$BACKUP_DIR" \
  --candidate-bytes 104857600 --wal-backlog-bytes 268435456 \
  --output "$STORE_PLAN_PATH" \
  --alert-file "$ALERT_LOG" --alert-socket "$ALERT_SOCK" --alert-stderr \
  --json
```

The command emits canonical deterministic `store_plan` JSON (schema
`siso.pg-store-plan/1`) with no wall-clock timestamps or floats. Its SHA-256
hex digest (`store_plan_digest`) matches the raw file bytes consumed by
`erp_switch`.

Checks enforced:

- Capacity covers `2 * db_bytes + candidate_bytes + restore_bytes + wal_backlog_bytes`
  (plus live WAL directory bytes and four reserved WAL segments).
- PostgreSQL durability settings: `fsync=on`, `full_page_writes=on`, and
  `archive_mode=on`.
- Local tablespaces only, and backup target outside `data_directory`.
- `pg_stat_archiver` lag within `--max-archive-lag-seconds` (default 300 s) with
  no unrecovered archiver failure after the last archived WAL segment.
- `pg_locks` strictly filtered by `current_database()`, preventing locks in
  other databases on the same cluster from contaminating the plan.

## 2. Out-of-band disk-full alerts

[out_of_band_alert.py](../core/disk_os/pg_plan/out_of_band_alert.py) writes
NDJSON alarms (schema `siso.out-of-band-alert/1`) directly to non-database sinks
so a stopped or crashed PostgreSQL server cannot silence a full-disk alarm:

- Local append-only file with `O_APPEND` and `fsync` (mode `0600`).
- Local Unix stream or datagram socket (with `sun_path` length validation).
- `stderr`.

Each configured sink is attempted independently; one broken sink never blocks
the others. Operators can invoke `bin/siso-pg-plan alert` directly from disk
monitors or systemd `OnFailure=` hooks without contacting PostgreSQL.

## 3. Single-box systemd cgroup walls

[cgroup_walls.py](../core/disk_os/cgroup_walls.py) renders and verifies the four
required systemd units:

| Unit | Required invariants |
| --- | --- |
| `live.slice` | `CPUWeight=1000`, positive finite `MemoryLow` |
| `live-browsers.slice` | `Slice=live.slice`, never parented or bound to `test.slice` |
| `test.slice` | `CPUQuota<=350%`, positive finite `MemoryMax` |
| `watch.service` | `Nice=-5`, `OOMScoreAdjust=-500`, `TimeoutStartSec<=120`, not in `test.slice` |

Directory verification (`verify_unit_dir`) safely skips `*.service.d` (and other
`*.d`) drop-in directories and dangling symlinks, recording skipped entries for
auditability.

## 4. Weekly throwaway PG16+ restore drill

[restore_drill.py](../core/disk_os/restore_drill.py) verifies custom-format
PostgreSQL dumps on an isolated throwaway cluster:

1. Atomically writes `{"ok": false, "why": "started and not finished"}` to the
   receipt path (mode `0600`, `fsync`) before any restore work begins.
2. Enforces Unix domain socket `sun_path <= 90` bytes, falling back to a private
   `0700` short directory under `/tmp` when the preferred directory is too long.
3. Rejects empty backups (`user_tables == 0`). Framework migration and control
   tables (such as `schema_migrations`, `alembic_version`,
   `flyway_schema_history`, and `bedrock_switch_control`) do not count as user
   tables.
4. Stops the throwaway server and removes both the socket directory and data
   directory unconditionally in `finally`. Any cleanup error forces `ok: false`.
