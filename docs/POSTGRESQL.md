# PostgreSQL recovery proofs and signed code switches

Use Python 3.12+ and PostgreSQL 16 or newer. Put the complete PostgreSQL bin directory matching the primary's major version first in PATH. The verifier rejects a major version mismatch before physical recovery. Both commands use an explicit local Unix socket. They ignore inherited libpq settings and never prompt for a password. Provision local authentication for the operator independently. Keep backups, archives, keys and the install root private and outside the data directory.

```sh
export PYTHONPATH=core
python3 -m disk_os.pg_recovery.cli --help
python3 -m disk_os.erp_switch.cli --help
TZ=UTC python3 -m unittest tests/test_pg_recovery.py tests/test_erp_switch.py
```

## Capture a recovery set

Use a trusted primary with fsync, full-page writes and continuous WAL archiving enabled. Use the same PostgreSQL build and architecture for replay. External tablespaces are unsupported. Create the dedicated probe table once with the SQL in [physical.py](../core/disk_os/pg_recovery/physical.py) (`PROBE_TABLE`). Configure the server's `archive_command` to publish complete WAL segments atomically in a private archive directory dedicated to this cluster. [wal_copy.py](../core/disk_os/pg_recovery/wal_copy.py) implements this protocol with `archive ARCHIVE_DIR %f %p`. The verifier never changes the source server configuration.

Provide a frozen export of the object and sidecar checkpoint. Under the files directory, `checkpoint.json` contains the following fields. Replace the example placeholders with lowercase SHA-256 hex digests of the actual files at `objects/blob/v1` and `sidecars/index`.

```json
{"objects":{"blob":{"version":"v1","sha256":"<object digest>"}},"sidecars":{"index":"<sidecar digest>"}}
```

```sh
python3 -m disk_os.pg_recovery.cli capture --socket "$SOCKET" --user "$OPERATOR" --database sample \
  --archive "$ARCHIVE" --files "$FILES" --folder "$NEW_SET" \
  --candidate-bytes 104857600 --wal-backlog-bytes 268435456 --dry-run --json
```

Replace `--dry-run` with `--apply` to create a new directory, take both backups, **commit a synthetic probe row** containing the checkpoint digest, create a named restore point, and switch WAL. The operator supplies sizing estimates and provisions the protected copies. The capacity check reserves space for two copies, the candidate, an isolated restore and the WAL backlog. No replication durability claim is accepted.

The logical proof compares the schema (excluding ownership and ACLs) and sorted table contents, including duplicates. Role, membership, database, tablespace and schema inventory is separate. It excludes passwords. Concurrent changes during capture can cause refusal. The physical proof checks the manifest and WAL range, starts a fresh private copy with source settings disabled and compares the binary probe at the exact paused replay LSN. Only a successful proof publishes `RecoverySet.v1.json`. Keep its digest independently. Recheck that digest, backup bytes, live cluster, probe row and checkpoint with the following command.

```sh
python3 -m disk_os.pg_recovery.cli verify --socket "$SOCKET" --user "$OPERATOR" --database sample \
  --files "$FILES" --folder "$NEW_SET" --digest "$SET_DIGEST" --json
```

## Provision the writer contract

Use a dedicated install root with the receiver's public keys and profile. Leave out SQLite and library settings. Install the control table and trigger function once as a trusted owner with `disk_os.erp_switch.control.install(pg, schema_version)`, where `pg` is a [Pg](../core/disk_os/pg_recovery/pg.py) connection. Bootstrap starts closed at epoch zero. The first signed release uses a null prior artifact digest.

Grant the application only the necessary DML on protected tables. It must have no ownership, DDL, trigger bypass or control-table privileges. Attach a statement trigger to **every** write surface, including direct partition and job/outbox access. Use the corresponding trigger argument for each table.

```sql
CREATE TRIGGER writer_guard BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE
ON public.items FOR EACH STATEMENT EXECUTE FUNCTION public.bedrock_writer_guard('business');
-- Use 'jobs' for leases and 'effects' for outbound dispatch claims.
```

A trusted launcher supplies the release ID and epoch to each writer. Each transaction sets `bedrock.release_id` and `bedrock.writer_epoch` locally to that grant. The trigger checks both and holds a shared lock through commit. These values fence stale sessions. They are not credentials. Isolate the launcher, operator role and trusted adapter from application code. External dispatchers must honor the effects grant and both hold files. Recover before starting services on boot.

## Switch code

Sign a separate `Compatibility.v1` descriptor with the manifest's Ed25519 key using the same canonical JSON rules. [The test builder](../tests/test_erp_switch.py) shows the exact fields. Include `schema`, `key_id`, `sequence`, `manifest_digest`, `artifact_sha256`, `previous_artifact_sha256`, `source_plan_digest`, `store_plan_digest`, `recovery_set_digest`, `schema_min`, `schema_max`, `old_reader_compatible` and `signature`. Plan digests cover the raw file bytes. The manifest must use migration mode `none`. The supervisor never runs a release's migration, service or health commands.

```sh
python3 -m disk_os.erp_switch.cli apply --socket "$SOCKET" --user "$OPERATOR" --database sample \
  --root "$ROOT" --profile sample --manifest "$MANIFEST" --artifact "$ARTIFACT" \
  --descriptor "$DESCRIPTOR" --source-plan "$SOURCE_PLAN" --store-plan "$STORE_PLAN" \
  --recovery "$NEW_SET" --files "$FILES" --probe "$TRUSTED_ADAPTER" --dry-run --json
```

Remove `--dry-run` for activation. The absolute probe executable is an operator-owned adapter outside the release. It receives one JSON request on stdin with nonce, release ID, artifact digest, schema version, read-only mode and disabled jobs and effects. It must inspect the actual candidate with a read-only role or transaction, check one allowed and one denied route, and measure attempted writes, job leases and outbound effects independently. Return the observed request fields plus `allowed_status=200`, `denied_status=403`, and integer zeros for `writes`, `job_leases` and `outbound_effects` as JSON on stdout. The adapter is a trust boundary. The supervisor cannot sandbox external network activity or verify an adapter that fabricates counters.

Activation ends at `JOBS_ENABLED` with outbound dispatch held. After comparing the outbox with actual delivery, use `reconcile --writer-epoch N` with the same root and connection flags to enable dispatch. Use `reverse` for a failed active release and `recover` on boot. An interrupted switch before reconciliation reverses to the previous signed tree when provably safe. From `OPEN_INTENT` onward this requires signed compatibility and a fresh epoch on the same primary. Reversal leaves jobs and effects disabled. An ambiguous state or incompatible prior release persists both hold files and requires operator repair. There is no automatic data restore or automatic clearing of a hold.
