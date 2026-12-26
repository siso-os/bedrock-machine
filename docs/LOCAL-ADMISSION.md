# Offline admission

Run the verifier from a trusted installation before starting a candidate. Supply a fresh run ID,
the expected host profile, the actual artifact and the release directory independently of the
signed evidence. Keep the policy, receiver key store and existing, private receiver state directory
under operator control outside the release. Use a trusted Python. Its strict RFC 8032 check
decides the signature. When OpenSSL 3 or newer is on PATH or in Homebrew's `openssl@3`, it must
agree too. Add `--require-openssl` to refuse with `REJECT_OPENSSL_REQUIRED` when there is none.

```sh
PYTHONPATH=core python3 -m disk_os.local_admission verify --json \
  --admission evidence.json --run run-1 --host-profile isolated \
  --artifact release/sample.bin --candidate release \
  --policy operator.rules --keys keys.json --state state
```

Start only on exit 0 and `ADMIT`. Exit 1 means `DENY`. Exit 4 means `HALT`.
For missing or untrusted inputs only the verdict and reasons are returned.

## Evidence

A trusted host recorder signs the envelope containing `key_id` and `admission` with Ed25519.
Use the [receiver's canonical bytes](../core/disk_os/release_receiver/trust.py) and add the
base64 signature as the envelope's `signature`. See the [executable fixture](../tests/local_admission/test_local_admission.py)
for every field and an example of the signing format.

- `admission.schema` is `siso.bedrock-machine-admission/1`. The recorder sets `verdict` to
  `ADMIT` only after all [checks](../core/disk_os/local_admission/contracts.py) pass, with empty `reasons`.
- The decision and its `observer_proof` both carry `run`, `host_profile`, `artifact_sha256`,
  `policy_digest`, `issued_at` and `expires_at`. Hash the exact bytes of the artifact and policy
  with SHA-256 and use lowercase hex. Times are RFC 3339 UTC. Expiry is exclusive.
- `render_platform_policy("darwin")` returns a pf anchor. The Linux version returns an nftables
  table for an isolated namespace. Supply the observed rules as `observer_proof.rules`.
  The recorder must establish that the policy is active in the candidate's network context.
  Rendering a file alone provides no such evidence. The verifier never loads firewall rules.
- `inspect_platform` reads interfaces, numeric routes and resolvers. Complete the signed
  [runtime profile](../core/disk_os/local_admission/profile.py) with the effective application
  and forwarding settings. Only loopback literals are allowed for local network services.
- Prove a successful local control and record the inner denial counter immediately before and
  after each controlled synthetic probe in [probe order](../core/disk_os/local_admission/observer.py).
  The independent outer observer covers all non-loopback interfaces over the same window.
  The verifier only reads observations. It sends no probes and runs no candidate code.

## Drift and restart

Call `enforce_drift_interlock(admission, event, state=state)` on the verified in-memory decision.
Use `None` at startup and for periodic expiry checks. Report `policy_changed`, `observer_stopped`,
`unexpected_outbound_attempt` or `proof_expired` immediately. Stop on any halt or error.

Senders honor `OUTBOUND_PAUSED.json`. A hold, an `ADMISSION_SEALED.json` seal or an interrupted
publication blocks admission on restart. The interlock repairs a missing marker. It never
clears one. An operator must contain the cause, inspect the evidence and reconcile all pending
effects and any other holds before retiring both markers and obtaining a fresh signed run.
