"""Print an observe-only Disk OS policy for a PostgreSQL production box."""
import argparse
import json
from pathlib import Path

PROFILE = "production-box"
FLOOR_GIB = 64
PROTECTED = ("/etc", "/srv", "/var/lib/postgresql", "/var/log/postgresql", "/var/backups")


def preset(*, pg_data=(), protect=()):
    paths = list(PROTECTED)
    for path in (*pg_data, *protect):
        if not isinstance(path, str) or not Path(path).is_absolute() or ".." in Path(path).parts or not Path(path).name:
            raise ValueError("protected paths must be absolute directories below the filesystem root")
        paths.append(path)
    # PostgreSQL can put live WAL on a different volume through a symlink.
    paths.extend(str(Path(data) / "pg_wal") for data in pg_data)
    return {
        "profile": PROFILE,
        "aim_gib": 96,
        "use_catalog_defaults": False,
        "sacred_paths": list(dict.fromkeys(paths)),
        "scan_roots": [], "cache_paths": [], "scratch_roots": [], "tmp_roots": [],
        "worktree_roots": [], "archive_roots": [], "package_stores": [],
        "native_prunes": [], "emergency_native_prunes": [], "cache_keep_latest": [],
        "share": {"roots": [], "isolate_db": True},
        "erp_switch": {"require_admission": True},
    }


def validate(raw):
    """Only additional protected paths may vary. Never inherit cleanup rules from a merged template."""
    paths = raw.get("sacred_paths") if isinstance(raw, dict) else None
    if (not isinstance(paths, list) or raw != preset(protect=paths)
            or raw["share"]["isolate_db"] is not True or raw["erp_switch"]["require_admission"] is not True
            or raw["use_catalog_defaults"] is not False):
        raise ValueError("invalid production-box policy")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--pg-data", action="append", required=True, help="absolute cluster directory, repeat per cluster")
    parser.add_argument("--protect", action="append", default=[], help="additional absolute directory, repeat as needed")
    args = parser.parse_args(argv)
    try:
        policy = preset(pg_data=args.pg_data, protect=args.protect)
    except ValueError as error:
        parser.error(str(error))
    print(json.dumps(policy, indent=2))


if __name__ == "__main__":
    main()
