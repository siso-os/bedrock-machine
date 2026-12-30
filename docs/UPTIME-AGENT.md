# siso-uptime-agent

Watches one machine and says what broke. It reads the kernel's memory, processor, load, pressure and out-of-memory counters,
probes local HTTP and Unix socket services, and prints one scrubbed incident packet per problem. It changes nothing and sends nothing:
your notifier reads the packets from its output.

Rust standard library only, no `unsafe`, no dependencies.

```sh
bin/siso-uptime-agent once  --config uptime.json                     # one status document
bin/siso-uptime-agent watch --config uptime.json --interval-ms 15000 # one line per new incident
bin/siso-uptime-agent bench --ticks 1000                             # cost of a round on this machine
```

`bin/siso-uptime-agent` builds the helper once and then becomes it. Add `--sysroot <dir>` to read `/proc` and `/sys` from a copy.

## Configuration

```json
{
  "env": "live",
  "failsToDown": 3,
  "parts": [
    {"id": "app:api", "kind": "http", "target": "http://127.0.0.1:8080/healthz", "timeoutMs": 2000},
    {"id": "db:socket", "kind": "unix", "target": "/run/postgresql/.s.PGSQL.5432"},
    {"id": "backup:stamp", "kind": "stamp", "target": "/var/lib/backup/last-ok", "maxAgeMs": 90000000},
    {"id": "host:mem", "kind": "host_memory", "target": "/proc/meminfo", "floorMiB": 512},
    {"id": "app:oom", "kind": "cgroup_oom", "target": "system.slice"},
    {"id": "app:psi", "kind": "cgroup_psi", "target": "system.slice", "resource": "memory"}
  ]
}
```

| Kind | Red when |
|---|---|
| `http` | The status is not `expect` (200), or there is no answer inside `timeoutMs`. Plain `http://` only |
| `unix` | The socket is missing or refuses a connection |
| `stamp` | The file is older than `maxAgeMs` |
| `host_memory` | Free memory is under `floorMiB`, or swap use is over `swapWarnPct` / `swapCritPct` |
| `host_cpu`, `cgroup_memory`, `cgroup_cpu`, `cgroup_psi` | The percentage is over `warnPct` / `critPct` |
| `host_load` | The one-minute load is over `warnPct` / `critPct`, read as plain load numbers |
| `cgroup_oom` | The kernel killed something since the last round. Reported at once, without waiting for `failsToDown` |
| `cgroup` | Systemd units in the folder let `testing.slice` starve `production.slice` |
| `slo` | The file is missing or empty |

- **Hosts.** Only loopback is probed. Add others to `allowHosts` or `SISO_UPTIME_ALLOW_HOSTS`. `denyHosts` and `SISO_UPTIME_DENY_HOSTS` always win.
- **Noise.** `failsToDown`, `oksToUp`, `cooldownMs`, `flapFlips` and `flapWindowMs` tune when a packet is printed. `quiet` lists parts that never print one; `slo` parts cannot be quiet.
- **Release.** `releaseSha` and `lastGoodSha` (or `SISO_RELEASE_SHA` and `SISO_LAST_GOOD_SHA`) are copied into each packet.

A packet has the schema `siso-machine/incident-packet@1` and a status document `siso-machine.watchdog-status/1`. Emails, phone numbers,
tokens, cookies and stream keys are removed from every packet. `inspectCmd` always comes from a short list of read-only commands.

## Run it as a service

[siso-uptime-agent.service](../ops/systemd/siso-uptime-agent.service) runs it behind [`siso-log-scrub supervise`](../core/native/log-scrub/Cargo.toml).
Link both commands into `~/.local/bin`, write `~/.config/siso-machine/uptime.json`, copy the unit to `~/.config/systemd/user` and enable it.
