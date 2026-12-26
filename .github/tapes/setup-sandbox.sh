#!/usr/bin/env bash
# Deterministic temporary sandbox for VHS v2 hero tapes (zero host mutations, zero private paths).
# Sourced inside the hidden preamble of .github/tapes/hero-{dark,light}.tape.

export PS1='$ '
export TZ=UTC
export PYTHONDONTWRITEBYTECODE=1
export SISO_MOVE_GUARD_DECISIONS=/dev/null

export DEMO_ROOT="/tmp/bm-demo"
rm -rf "${DEMO_ROOT}"
mkdir -p "${DEMO_ROOT}/state" "${DEMO_ROOT}/lanes" "${DEMO_ROOT}/sacred" "${DEMO_ROOT}/release"

export XDG_STATE_HOME="${DEMO_ROOT}/state"
export SISO_DISK_POLICY="${DEMO_ROOT}/policy.json"
export SISO_RELEASE_ROOT="${DEMO_ROOT}/release"

# Build a real bare remote + primary repo + linked git worktree with a 2 MiB regenerable node_modules dir.
git init --bare -q "${DEMO_ROOT}/remote.git"
git init -q "${DEMO_ROOT}/primary"
git -C "${DEMO_ROOT}/primary" config user.email "demo@example.com"
git -C "${DEMO_ROOT}/primary" config user.name "Demo"
printf "node_modules/\ndist/\n" > "${DEMO_ROOT}/primary/.gitignore"
printf "print('bedrock-machine ready')\n" > "${DEMO_ROOT}/primary/app.py"
git -C "${DEMO_ROOT}/primary" add .gitignore app.py
git -C "${DEMO_ROOT}/primary" commit -q -m "init"
git -C "${DEMO_ROOT}/primary" remote add origin "${DEMO_ROOT}/remote.git"
git -C "${DEMO_ROOT}/primary" push -q -u origin HEAD
git -C "${DEMO_ROOT}/primary" worktree add -q -b feat/demo "${DEMO_ROOT}/lanes/app-wt" HEAD
mkdir -p "${DEMO_ROOT}/lanes/app-wt/node_modules/pkg"
python3 -c "open('${DEMO_ROOT}/lanes/app-wt/node_modules/pkg/bundle.bin','wb').write(b'\0'*(2*1024*1024))"

# Real fail-closed storage policy protecting sacred/ and declaring lanes/ as L2 worktree_roots.
cat > "${SISO_DISK_POLICY}" <<EOF
{
  "sacred_paths": ["${DEMO_ROOT}/sacred"],
  "worktree_roots": ["${DEMO_ROOT}/lanes"],
  "hibernation_dirs": ["node_modules", "dist"]
}
EOF

# Real initialized release-receiver root using public RFC 8032 test-vector Ed25519 key (no private key).
cat > "${SISO_RELEASE_ROOT}/keys.json" <<'EOF'
{
  "schema": "siso.bedrock-machine-keys/1",
  "keys": {
    "rel-2026": {
      "status": "active",
      "public_key": "ed25519:11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
    }
  }
}
EOF
chmod 600 "${SISO_RELEASE_ROOT}/keys.json"
cat > "${SISO_RELEASE_ROOT}/config.json" <<'EOF'
{"profile": "demo-box"}
EOF
