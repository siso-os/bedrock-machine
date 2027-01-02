# The Agency OS client

`bin/agency` gives every client the same signed Agency OS release, one ring of clients after the other. It can go back with one command
and it reports faults without personal data. It is the [release receiver](RELEASE-RECEIVER.md) with four things added: rings, a
rehearsal, a client's own code beside the core, and private reports. Signatures, backups, the flip and the way back are the receiver's.

## A client repository

```text
agency.json     the few lines below
own/            the client's own code. An upgrade never writes to it
brand/          logo, colours, words
```

```json
{
  "version": "latest",
  "ring": 3,
  "packs": ["orders", "chat"],
  "release_url": "https://github.com/acme/agency-os/releases/latest/download",
  "public_key": "ed25519:<base64>"
}
```

| Field | Rule |
|---|---|
| `version` | `latest` follows the ring. An exact version, such as `2.4.0`, stays on that one |
| `ring` | `0` our own machines, `1` trials, `2` one client in ten, `3` everybody. Whoever adds a client picks its ring |
| `channel` | Which rollout to follow. Default `stable` |
| `packs` | The packs the app loads. A pack that the signed release does not list is refused |
| `own_dir`, `brand_dir` | Default `own` and `brand`. Inside this folder, and without links |
| `release_url` | An https folder with the files of the release |
| `public_key` | The key you trust on the first run. After that `keys.json` decides, so a key can be replaced or revoked |

Unknown fields are refused. `agency check` validates the file and `agency schema` prints its JSON Schema.

## On a client machine

```bash
export SISO_RELEASE_ROOT=/srv/agency      # the install folder, outside the client repository
agency init                               # once: trust the key, write keys.json and config.json, mount own/ and brand/
agency upgrade                            # from a timer. Installs when this client's ring is open, otherwise says what it waits for
agency rollback                           # back to the release before
agency status                             # what runs, whether it is still the signed bytes, what waits
agency mount                              # after a change in own/, brand/ or packs
```

Run them in the folder with `agency.json`, or add `--client DIR`. `--json` prints one JSON object. Before the first upgrade, add `db_path`,
`library_dir`, `service_stop` and `service_start` to `config.json` in the install folder ([what they mean](RELEASE-RECEIVER.md#set-up-a-machine)).
Exit codes are the receiver's, and a client that waits for its ring exits 0. After a halt, use `siso-release-receive recover`.

An upgrade runs in this order, and the first step that fails ends it:

1. Check the signature of the rollout record, its age and its revision. An older record than the last one seen is refused.
2. Ask whether this ring is open.
3. Check the signature of the manifest, that it is the one the rollout names, and the SHA-256 of the artifact.
4. **Rehearse** while the old release still serves: copy the database, run the new migration on the copy, then `bin/rehearse` if the
   release has one. Nothing has stopped yet, and a failure here changes nothing and uses up no sequence number.
5. Stop, back up, migrate, flip, start, check the health. On failure, go back.

## How the app finds `own/`

`agency mount` copies `own/` and `brand/` to read-only folders named after their content and writes `mounts.json`:

```json
{"schema": "siso.agency-mounts/1", "core": "current", "own": "own-<hash>", "brand": "brand-<hash>", "packs": ["chat", "orders"]}
```

The app loads the core from `$SISO_RELEASE_ROOT/current` and the client's code from `$SISO_RELEASE_ROOT/bundles/<own>`. Programs in a release
(`migrate`, `bin/rehearse`, `health_check`) get `SISO_OWN_DIR`, `SISO_BRAND_DIR` and `SISO_AGENCY_MOUNTS`. In `bin/rehearse`, load the client's
code against the new core and exit with an error if it no longer fits: that client then stays on its release.

- A release that changes its own files or a bundle during its health check is undone.
- Python caches (`__pycache__`) in `own/` are not copied.
- The core of one release has the same `core_sha256` in `agency status` on every client. A file changed by hand shows up there.
- A core upgrade and a change in `own/` are two commands, so you always know which of them broke something.

## Publish a release

Put these at `release_url`: `agency-rollout-<channel>.json`, and for each platform `agency-os-<platform>-<arch>.json` (a
[manifest](RELEASE-RECEIVER.md#the-manifest) with `"profile": "agency-os"`) with its artifact. `key_id` is what `agency check` prints.

The rollout record says which release, which manifests, and how far it may go:

```json
{
  "schema": "siso.agency-rollout/1", "key_id": "agency-<hash>", "channel": "stable",
  "version": "2.4.0", "sequence": 12, "revision": 1,
  "issued_at": "2027-03-01T12:00:00Z", "expires_at": "2027-03-02T12:00:00Z",
  "manifests": {"linux-x86_64": "<sha256 of the manifest's signed bytes>"},
  "packs": ["chat", "orders"], "max_fault_bp": 200, "halted": false,
  "rings": [
    {"opened_at": null, "soak_hours": 24, "min_reports": 20, "reports": 0, "faults": 0},
    {"opened_at": null, "soak_hours": 48, "min_reports": 50, "reports": 0, "faults": 0},
    {"opened_at": null, "soak_hours": 72, "min_reports": 500, "reports": 0, "faults": 0},
    {"opened_at": null, "soak_hours": 1, "min_reports": 1, "reports": 0, "faults": 0}
  ]
}
```

Let a job do this every hour, with every report received so far, then sign the result and publish it:

```bash
agency advance --rollout last.json --reports reports.jsonl --json | python3 -c 'import json,sys; print(json.dumps(json.load(sys.stdin)["rollout"]))' > next.json
PYTHONPATH=core python3 -c 'import json,sys; from disk_os.release_receiver.trust import canonical_bytes
sys.stdout.buffer.write(canonical_bytes(json.load(open("next.json"))))' > message
openssl pkeyutl -sign -rawin -inkey release-key.pem -in message | base64 -w0    # goes into "signature"
```

`advance` opens the next ring when every ring before it was open for `soak_hours`, sent `min_reports` good reports (one machine sends at most
one an hour) and has no more than `max_fault_bp` faulty reports for every 10,000 good ones. Silence never opens a ring. Too many faults in **any**
ring set `halted`, and it stays set: publish the fix under a higher `sequence`. Clients check the same numbers again themselves. A record is good
for seven days at most, so keep the job running: without a fresh record nobody upgrades.

A halt stops clients that do not have the release yet. Those that have it keep it, and `agency upgrade` says `release_was_halted`.

## What leaves the machine

```bash
agency fault --code DATABASE_ERROR < trace.txt        # keep one fault. Reads a stack trace, or a rule code such as orders/no-total
agency report                                         # show what would be sent, word for word
agency report --send https://reports.example.com/v1 --status-code 200 --latency-ms 80 --uptime-h 5
```

Nothing is sent without `--send`. One report is exactly these eight fields:

| Field | What may be in it |
|---|---|
| `release_version`, `ring` | `2.4.0`, and 0 to 3 |
| `os_pack_ids` | Only ids from the signed list of the release. A private pack is left out |
| `fault_fingerprint` | SHA-256 of the error type and the functions it went through. Messages, folders and line numbers are dropped before hashing, and the client's own code only counts as `own`. 64 zeros mean no fault |
| `error_code` | One of a fixed list in [`faults.py`](../core/disk_os/agency/faults.py) |
| `count` | Whole number |
| `window_start` | The hour, and no closer |
| `health_ints` | `uptime_h`, `latency_bucket` (0 to 9) and `status_code` |

A report with an email address, a phone number, a URL, SQL, plain words, an unknown key or a missing one is refused whole. It is never cleaned
and sent. The refusal names the field and the kind, and not the value. Whoever collects reports should run the same check:
`faults.parse(body, packs)`.

## Limits

- One SQLite database, as with the receiver. A release with a migration is refused on a machine without `db_path`. PostgreSQL
  switches go through [the supervisor](POSTGRESQL.md).
- A hash cannot be read by the check. `agency fault` computes it properly, but a program that sends its own reports could hide something there.
- The collector sees the address a report came from. Keep no access log there.
- Reports carry no client id, so a collector cannot tell one machine from another. It must decide who may send: false
  faults stop a rollout.
- The rehearsal runs release code with the rights of the installing user. The signature is what makes that code trusted.
- Old releases and bundles are never deleted. Bundles are read-only, so run `chmod -R u+w` before you remove an install folder by hand.
