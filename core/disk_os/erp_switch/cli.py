"""Coordinate code-only PostgreSQL switches with a trusted host probe."""
from pathlib import Path
import subprocess
import sys

from ..pg_recovery.cli import arguments, execute
from ..pg_recovery.logical import canonical
from ..release_receiver.engine import Receiver
from ..release_receiver.errors import Refused
from ..release_receiver.trust import strict_json
from .contract import Admission
from .supervisor import Supervisor


def command(pg, args):
    if args.db_path is not None or args.library_dir is not None:
        raise Refused("code_only_required")
    supervisor = Supervisor(Receiver(args.root, profile=args.profile, keys=args.keys), pg)
    if args.command == "apply":
        def trusted_probe(request):
            result = subprocess.run([args.probe], input=canonical(request), stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, timeout=60,
                                    env={"PATH": "/usr/bin:/bin", "PGOPTIONS": "-c default_transaction_read_only=on"})
            if result.returncode:
                raise Refused("probe_adapter_failed")
            return strict_json(result.stdout)

        paths = {name: getattr(args, name) for name in ("manifest", "artifact", "descriptor", "source_plan",
                                                        "store_plan", "recovery", "files")}
        if not all(paths.values()) or not args.probe or not args.probe.is_absolute():
            raise Refused("switch_inputs_required")
        inputs = (args.admission, args.admission_policy, args.admission_run)
        admission = None
        if any(value is not None for value in inputs):
            if not all(inputs):
                raise Refused("admission_inputs_required")
            admission = Admission(*inputs)
        return supervisor.apply(**paths, probe=trusted_probe, dry_run=args.dry_run,
                                admission=admission, disk_policy=args.disk_policy)
    if args.dry_run:
        rec = supervisor._read()
        return {"action": "would_" + args.command, "phase": rec and rec["phase"]}
    if args.command == "reconcile":
        return supervisor.reconcile(args.writer_epoch)
    if args.command == "recover":
        return supervisor.recover()
    return supervisor.reverse()


def main(argv=None):
    parser = arguments(__doc__)
    parser.add_argument("command", choices=("apply", "recover", "reverse", "reconcile"))
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--profile")
    parser.add_argument("--writer-epoch", type=int)
    parser.add_argument("--disk-policy", type=Path, help="Disk OS policy.json for apply")
    parser.add_argument("--admission", type=Path, help="signed local admission envelope")
    parser.add_argument("--admission-policy", type=Path, help="operator firewall rules")
    parser.add_argument("--admission-run", help="independently supplied run ID")
    for name in ("keys", "manifest", "artifact", "descriptor", "source-plan", "store-plan", "recovery", "files",
                 "probe", "db-path", "library-dir"):
        parser.add_argument("--" + name, type=Path)
    return execute(parser.parse_args(argv), command)


if __name__ == "__main__":
    sys.exit(main())
