#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"
LOCK_FILE="$REPO_ROOT/environment/images.lock.json"
LOCAL_FILE="$REPO_ROOT/environment/images.local.json"

ALLOW_UNVERIFIED_OS=0
ALLOW_BARE_METAL=0
FORCE_REBUILD=0
SKIP_APT=0
SKIP_VENV=0

usage() {
  cat <<'EOF'
Usage: ./setup.sh [OPTIONS]

Prepare a fresh Ubuntu 26.04 LTS x86-64 VM to run live transport recovery
experiments. Safe to rerun: completed steps and already-verified images are
skipped, so rerunning resumes after a transient failure.

Options:
  -h, --help                 Show this help and the full list of system changes
      --allow-unverified-os  Continue on an Ubuntu version other than 26.04 LTS
                             (marks this setup as unverified)
      --allow-bare-metal     Continue outside a virtual machine (confirms that
                             experiments may modify host networking)
      --rebuild              Rebuild the three custom endpoint images even if
                             they already pass verification
      --skip-apt             Skip host APT installation and Docker daemon config
      --skip-venv            Skip creating the repository .venv directory

System changes made by this script:
  1. Installs host APT packages (non-interactive, --no-install-recommends):
       docker.io, docker-buildx, tshark (debconf preseeded with
       wireshark-common/install-setuid=false), zstd, python3-venv, python3-pip,
       iproute2, ethtool, iputils-ping, ca-certificates, curl, git, openssl,
       kmod, make.
  2. Installs linux-modules-extra-$(uname -r) ONLY if any required kernel
     module (openvswitch, sch_netem, sch_htb, veth, tls) is missing.
  3. Ensures /etc/docker/daemon.json sets "min-api-version": "1.24" (preserving
     any existing keys) so Containernet's Docker client works on Docker 29+,
     and restarts docker.service only when that file changes.
  4. Enables and starts docker.service and adds the invoking non-root user to
     the docker group.
  5. Pulls 5 pinned x86-64 Docker images by digest (containernet, quic-go,
     neqo, picoquic, ngtcp2) and builds 3 pinned endpoint images (tcp,
     quic-go-patched, picoquic-updated) inside a temporary directory that is
     removed on exit.
  6. Verifies all 8 images against environment/images.lock.json and writes
     local image IDs to environment/images.local.json (ignored by Git).
  7. Creates .venv/ in the repository root with matplotlib and PyYAML (matching
     the Makefile).

What this script does NOT change:
  - Does not configure CPU shielding, GRUB, sysctls, or firewall rules.
  - Does not create Open vSwitch bridges or alter host network interfaces.
  - Does not run any experiments.

Note: Reproducing paper figures and tables from included measurements (`make
reproduce`) requires only Python 3.10+ and does NOT require running ./setup.sh.
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 1
}

step() {
  local num="$1"
  local total="$2"
  local msg="$3"
  printf '\n[%s/%s] %s\n' "$num" "$total" "$msg"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --allow-unverified-os)
      ALLOW_UNVERIFIED_OS=1
      shift
      ;;
    --allow-bare-metal)
      ALLOW_BARE_METAL=1
      shift
      ;;
    --rebuild)
      FORCE_REBUILD=1
      shift
      ;;
    --skip-apt)
      SKIP_APT=1
      shift
      ;;
    --skip-venv)
      SKIP_VENV=1
      shift
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      echo "Run ./setup.sh --help for usage." >&2
      exit 2
      ;;
  esac
done

command -v python3 >/dev/null 2>&1 || die "python3 is required. Install python3 and rerun ./setup.sh."
[[ -f "$LOCK_FILE" ]] || die "Missing $LOCK_FILE. Run ./setup.sh from a complete repository checkout."

TARGET_USER="${SUDO_USER:-${USER:-}}"
if [[ -z "$TARGET_USER" ]]; then
  TARGET_USER="$(id -un)"
fi
TARGET_GROUP="$(id -gn "$TARGET_USER" 2>/dev/null || true)"

as_root() {
  if [[ "$EUID" -eq 0 ]]; then
    "$@"
  else
    command -v sudo >/dev/null 2>&1 || die "sudo is required to install host packages and configure Docker."
    sudo "$@"
  fi
}

docker_direct_ok() {
  [[ "$EUID" -eq 0 ]] || docker info >/dev/null 2>&1
}

run_docker() {
  if docker_direct_ok; then
    DOCKER_BUILDKIT=1 BUILDKIT_PROGRESS=plain docker "$@"
  else
    as_root env DOCKER_BUILDKIT=1 BUILDKIT_PROGRESS=plain docker "$@"
  fi
}

run_verify() {
  if docker_direct_ok; then
    PYTHONPATH="$REPO_ROOT" python3 -m environment.verify "$@"
  else
    as_root env PYTHONPATH="$REPO_ROOT" python3 -m environment.verify "$@"
  fi
}

fix_local_file_owner() {
  if [[ -f "$LOCAL_FILE" && -n "$TARGET_USER" && "$TARGET_USER" != "root" && -n "$TARGET_GROUP" ]]; then
    as_root chown "$TARGET_USER:$TARGET_GROUP" "$LOCAL_FILE"
  fi
}

WORK_DIR=""
cleanup() {
  if [[ -n "$WORK_DIR" && -d "$WORK_DIR" ]]; then
    # Go makes downloaded module directories read-only. Leave the build flags unchanged.
    local cache="$WORK_DIR/quic-go-build/gopath/pkg/mod"
    if [[ -d "$cache" ]]; then
      chmod -R u+w -- "$cache"
    fi
    rm -rf -- "$WORK_DIR"
  fi
}
trap cleanup EXIT

TOTAL_STEPS=7

# ---------------------------------------------------------------------------
step 1 "$TOTAL_STEPS" "Checking host prerequisites"
PREFLIGHT_ARGS=(--preflight)
if [[ "$ALLOW_UNVERIFIED_OS" -eq 1 ]]; then
  PREFLIGHT_ARGS+=(--allow-unverified-os)
fi
if [[ "$ALLOW_BARE_METAL" -eq 1 ]]; then
  PREFLIGHT_ARGS+=(--allow-bare-metal)
fi

if ! PYTHONPATH="$REPO_ROOT" python3 -m environment.doctor "${PREFLIGHT_ARGS[@]}"; then
  die "Host preflight failed. Resolve the items listed above and rerun ./setup.sh."
fi

if [[ "$ALLOW_UNVERIFIED_OS" -eq 1 ]]; then
  echo "WARNING: Continuing with --allow-unverified-os. This OS configuration is unverified."
fi
if [[ "$ALLOW_BARE_METAL" -eq 1 ]]; then
  echo "WARNING: Continuing with --allow-bare-metal. Experiments modify host networking."
fi

# ---------------------------------------------------------------------------
step 2 "$TOTAL_STEPS" "Installing host packages and kernel module support"
REQUIRED_PKGS=(
  docker.io
  docker-buildx
  tshark
  zstd
  python3-venv
  python3-pip
  iproute2
  ethtool
  iputils-ping
  ca-certificates
  curl
  git
  openssl
  kmod
  make
)
REQUIRED_MODS=(openvswitch sch_netem sch_htb veth tls)

missing_mods() {
  local mod
  local missing=()
  for mod in "${REQUIRED_MODS[@]}"; do
    if [[ -d "/sys/module/$mod" ]]; then
      continue
    fi
    if ! modprobe -n "$mod" >/dev/null 2>&1; then
      missing+=("$mod")
    fi
  done
  if (( ${#missing[@]} > 0 )); then
    printf '%s\n' "${missing[@]}"
  fi
}

if [[ "$SKIP_APT" -eq 1 ]]; then
  echo "Skipping APT installation (--skip-apt)."
else
  command -v apt-get >/dev/null 2>&1 || die "apt-get not found. Install dependencies manually and rerun with --skip-apt."

  missing_pkgs=()
  for pkg in "${REQUIRED_PKGS[@]}"; do
    if ! dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null | grep -qx 'install ok installed'; then
      missing_pkgs+=("$pkg")
    fi
  done

  if (( ${#missing_pkgs[@]} > 0 )); then
    echo "Installing missing packages: ${missing_pkgs[*]}"
    as_root env DEBIAN_FRONTEND=noninteractive apt-get update
    printf 'wireshark-common wireshark-common/install-setuid boolean false\n' | as_root debconf-set-selections
    as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing_pkgs[@]}"
  else
    echo "All required APT packages are already installed."
  fi

  mapfile -t mods_needed < <(missing_mods)
  if (( ${#mods_needed[@]} > 0 )); then
    extra_pkg="linux-modules-extra-$(uname -r)"
    echo "Missing kernel modules (${mods_needed[*]}); attempting to install $extra_pkg"
    as_root env DEBIAN_FRONTEND=noninteractive apt-get update
    if ! as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "$extra_pkg"; then
      die "Could not install $extra_pkg. Boot a standard Ubuntu generic kernel with Open vSwitch and tc qdisc modules, then rerun ./setup.sh."
    fi
    mapfile -t mods_still_missing < <(missing_mods)
    if (( ${#mods_still_missing[@]} > 0 )); then
      die "Kernel modules still unavailable after installing $extra_pkg: ${mods_still_missing[*]}. Boot a standard Ubuntu generic kernel and rerun ./setup.sh."
    fi
  else
    echo "Required kernel modules are available (${REQUIRED_MODS[*]})."
  fi
fi

# ---------------------------------------------------------------------------
step 3 "$TOTAL_STEPS" "Configuring Docker daemon and waiting until ready"
GROUP_ADDED=0
if [[ "$SKIP_APT" -eq 0 ]]; then
  daemon_status="$(as_root python3 - <<'PY'
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

path = Path("/etc/docker/daemon.json")
path.parent.mkdir(parents=True, exist_ok=True)
data = {}
if path.exists():
    raw = path.read_text(encoding="utf-8").strip()
    if raw:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"ERROR: {path} is not valid JSON: {exc}", file=sys.stderr)
            sys.exit(1)
        if not isinstance(data, dict):
            print(f"ERROR: {path} must contain a JSON object", file=sys.stderr)
            sys.exit(1)

current = data.get("min-api-version")
if current == "1.24":
    print("unchanged")
    sys.exit(0)

data["min-api-version"] = "1.24"
fd, tmp_name = tempfile.mkstemp(prefix=".daemon.json.", dir=str(path.parent))
tmp_path = Path(tmp_name)
try:
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.chmod(tmp_path, 0o644)
    if shutil.which("dockerd"):
        check = subprocess.run(
            ["dockerd", "--validate", "--config-file", str(tmp_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            check=False,
        )
        if check.returncode != 0:
            detail = (check.stderr or check.stdout).strip()
            print(f"ERROR: dockerd rejected updated {path}: {detail}", file=sys.stderr)
            sys.exit(1)
    os.replace(tmp_path, path)
    print("updated")
finally:
    if tmp_path.exists():
        tmp_path.unlink()
PY
  )" || die "Failed to update /etc/docker/daemon.json. Fix the file and rerun ./setup.sh."

  if [[ -n "$TARGET_USER" && "$TARGET_USER" != "root" ]] && getent group docker >/dev/null 2>&1; then
    if ! id -nG "$TARGET_USER" | tr ' ' '\n' | grep -qx 'docker'; then
      echo "Adding user $TARGET_USER to the docker group."
      as_root usermod -aG docker "$TARGET_USER"
      GROUP_ADDED=1
    fi
  fi

  if command -v systemctl >/dev/null 2>&1; then
    as_root systemctl enable --now docker >/dev/null
    if [[ "$daemon_status" == "updated" ]]; then
      echo "Updated /etc/docker/daemon.json with min-api-version 1.24; restarting Docker."
      as_root systemctl restart docker
    else
      echo "/etc/docker/daemon.json already allows Docker API 1.24."
    fi
  fi
fi

echo "Waiting for Docker daemon to respond..."
waited=0
max_wait=60
while (( waited < max_wait )); do
  if as_root docker info >/dev/null 2>&1; then
    break
  fi
  sleep 2
  waited=$((waited + 2))
done
if (( waited >= max_wait )); then
  die "Docker daemon did not respond within ${max_wait}s. Check 'sudo systemctl status docker' and rerun ./setup.sh."
fi
echo "Docker daemon is ready."

if ! run_docker buildx version >/dev/null 2>&1; then
  die "docker buildx is unavailable. Install docker-buildx and rerun ./setup.sh."
fi

# ---------------------------------------------------------------------------
step 4 "$TOTAL_STEPS" "Pulling pinned upstream images"
mapfile -t PULL_ENTRIES < <(python3 - "$LOCK_FILE" <<'PY'
import json, sys
lock = json.load(open(sys.argv[1], encoding="utf-8"))
for name, spec in lock.items():
    if "pull" in spec:
        print(f"{name}\t{spec['pull']}\t{spec.get('platform', 'linux/amd64')}")
PY
)

for entry in "${PULL_ENTRIES[@]}"; do
  IFS=$'\t' read -r img_name img_ref img_platform <<< "$entry"
  if run_verify --only "$img_name" --quiet >/dev/null 2>&1; then
    echo "  $img_name: already pulled and verified (skipping)"
    continue
  fi
  echo "  $img_name: pulling $img_ref"
  if ! run_docker pull --platform "$img_platform" "$img_ref"; then
    die "Failed to pull $img_name ($img_ref). Check network access to the image registry and rerun ./setup.sh to resume."
  fi
done

# ---------------------------------------------------------------------------
step 5 "$TOTAL_STEPS" "Building pinned endpoint images"
WORK_DIR="$(mktemp -d -t rcr-setup.XXXXXX)"
CA_BUNDLE="/etc/ssl/certs/ca-certificates.crt"
[[ -r "$CA_BUNDLE" ]] || die "Missing host CA certificate bundle at $CA_BUNDLE. Install ca-certificates and rerun ./setup.sh."

read_lock_field() {
  python3 - "$LOCK_FILE" "$1" "$2" <<'PY'
import json, sys
obj = json.load(open(sys.argv[1], encoding="utf-8"))[sys.argv[2]]
for part in sys.argv[3].split("."):
    obj = obj[part]
print(obj)
PY
}

build_tcp() {
  local tag
  tag="$(read_lock_field tcp tag)"
  if [[ "$FORCE_REBUILD" -eq 0 ]] && run_verify --only tcp --quiet >/dev/null 2>&1; then
    echo "  tcp: already built and verified (skipping)"
    return 0
  fi
  echo "  tcp: building $tag from frozen experiments/endpoints/tcp/"
  local ctx="$WORK_DIR/tcp-ctx"
  mkdir -p "$ctx"
  cp -a "$REPO_ROOT/experiments/endpoints/tcp/." "$ctx/"
  cp "$CA_BUNDLE" "$ctx/build-ca.crt"
  if ! run_docker build --no-cache --platform linux/amd64 \
    -f "$REPO_ROOT/environment/docker/tcp/Dockerfile" \
    -t "$tag" \
    "$ctx"; then
    die "Failed to build tcp image. If snapshot.ubuntu.com timed out, rerun ./setup.sh to resume."
  fi
}

build_quic_go_patched() {
  local tag repo commit patch_rel go_url go_sha256 goamd64 qlog_version
  tag="$(read_lock_field quic-go-patched tag)"
  if [[ "$FORCE_REBUILD" -eq 0 ]] && run_verify --only quic-go-patched --quiet >/dev/null 2>&1; then
    echo "  quic-go-patched: already built and verified (skipping)"
    return 0
  fi
  repo="$(read_lock_field quic-go-patched source.repo)"
  commit="$(read_lock_field quic-go-patched source.commit)"
  patch_rel="$(read_lock_field quic-go-patched source.patch)"
  go_url="$(read_lock_field quic-go-patched source.go_url)"
  go_sha256="$(read_lock_field quic-go-patched source.go_sha256)"
  goamd64="$(read_lock_field quic-go-patched source.goamd64)"
  qlog_version="$(read_lock_field quic-go-patched source.qlog_version)"

  echo "  quic-go-patched: cloning quic-go $commit, applying patch, and compiling with Go 1.27.0"
  local build_dir="$WORK_DIR/quic-go-build"
  mkdir -p "$build_dir/image"
  git clone "$repo" "$build_dir/quic-go" \
    || die "Failed to clone $repo. Check network access to GitHub and rerun ./setup.sh to resume."
  git -C "$build_dir/quic-go" checkout --detach "$commit" \
    || die "Failed to checkout quic-go commit $commit."
  git -C "$build_dir/quic-go" apply "$REPO_ROOT/environment/$patch_rel" \
    || die "Failed to apply $patch_rel to quic-go $commit."

  echo "  quic-go-patched: downloading and verifying Go toolchain"
  curl -fLsS "$go_url" -o "$build_dir/go.tar.gz" \
    || die "Failed to download Go toolchain from $go_url. Check network access and rerun ./setup.sh to resume."
  printf '%s  %s\n' "$go_sha256" "$build_dir/go.tar.gz" | sha256sum -c - \
    || die "Go toolchain archive checksum mismatch for $go_url."
  tar -xf "$build_dir/go.tar.gz" -C "$build_dir"

  (
    cd "$build_dir/quic-go"
    GOCACHE="$build_dir/gocache" \
    GOPATH="$build_dir/gopath" \
    CGO_ENABLED=0 \
    GOTOOLCHAIN=local \
    GOOS=linux \
    GOARCH=amd64 \
    GOAMD64="$goamd64" \
      "$build_dir/go/bin/go" build -trimpath \
      -ldflags="-X github.com/quic-go/quic-go/qlog.quicGoVersion=${qlog_version}" \
      -o "$build_dir/image/server" interop/server/main.go
  ) || die "Failed to compile patched quic-go server binary. Check network access to proxy.golang.org and rerun ./setup.sh."

  if ! run_docker build --no-cache --pull=false --network=none --platform linux/amd64 \
    -f "$REPO_ROOT/environment/docker/quic-go/Dockerfile" \
    -t "$tag" \
    "$build_dir/image"; then
    die "Failed to build quic-go-patched image. Rerun ./setup.sh to resume."
  fi
}

build_picoquic_updated() {
  local tag
  tag="$(read_lock_field picoquic-updated tag)"
  if [[ "$FORCE_REBUILD" -eq 0 ]] && run_verify --only picoquic-updated --quiet >/dev/null 2>&1; then
    echo "  picoquic-updated: already built and verified (skipping)"
    return 0
  fi
  echo "  picoquic-updated: building $tag (this compiles picotls and picoquic)"
  local ctx="$WORK_DIR/pico-ctx"
  mkdir -p "$ctx"
  cp "$CA_BUNDLE" "$ctx/build-ca.crt"
  if ! run_docker build --no-cache --platform linux/amd64 \
    -f "$REPO_ROOT/environment/docker/picoquic/Dockerfile" \
    -t "$tag" \
    "$ctx"; then
    die "Failed to build picoquic-updated image. If snapshot.ubuntu.com or GitHub timed out, rerun ./setup.sh to resume."
  fi
}

build_tcp
build_quic_go_patched
build_picoquic_updated

# ---------------------------------------------------------------------------
step 6 "$TOTAL_STEPS" "Verifying all images and recording local IDs"
if ! run_verify; then
  die "Image verification failed. Inspect the mismatch above or rerun ./setup.sh --rebuild."
fi
fix_local_file_owner

# ---------------------------------------------------------------------------
step 7 "$TOTAL_STEPS" "Setting up Python virtual environment and checking status"
if [[ "$SKIP_VENV" -eq 1 ]]; then
  echo "Skipping Python virtual environment (--skip-venv)."
elif [[ -f "$REPO_ROOT/.venv/.ready" ]]; then
  echo "Python virtual environment (.venv) is already ready."
else
  echo "Creating .venv and installing Python dependencies..."
  if [[ "$EUID" -eq 0 && -n "$TARGET_USER" && "$TARGET_USER" != "root" ]] && command -v runuser >/dev/null 2>&1; then
    runuser -u "$TARGET_USER" -- python3 -m venv "$REPO_ROOT/.venv"
    runuser -u "$TARGET_USER" -- "$REPO_ROOT/.venv/bin/python" -m pip install --quiet --upgrade pip
    runuser -u "$TARGET_USER" -- "$REPO_ROOT/.venv/bin/python" -m pip install --quiet 'matplotlib>=3.8,<4' 'PyYAML>=6,<7'
    runuser -u "$TARGET_USER" -- touch "$REPO_ROOT/.venv/.ready"
  else
    python3 -m venv "$REPO_ROOT/.venv"
    "$REPO_ROOT/.venv/bin/python" -m pip install --quiet --upgrade pip
    "$REPO_ROOT/.venv/bin/python" -m pip install --quiet 'matplotlib>=3.8,<4' 'PyYAML>=6,<7'
    touch "$REPO_ROOT/.venv/.ready"
  fi
fi

DOCTOR_ARGS=()
if [[ "$ALLOW_UNVERIFIED_OS" -eq 1 ]]; then
  DOCTOR_ARGS+=(--allow-unverified-os)
fi
if [[ "$ALLOW_BARE_METAL" -eq 1 ]]; then
  DOCTOR_ARGS+=(--allow-bare-metal)
fi

echo ""
if docker_direct_ok; then
  PYTHONPATH="$REPO_ROOT" python3 -m environment.doctor "${DOCTOR_ARGS[@]}"
else
  as_root env PYTHONPATH="$REPO_ROOT" python3 -m environment.doctor "${DOCTOR_ARGS[@]}"
fi

echo ""
echo "Setup complete."
if [[ "$GROUP_ADDED" -eq 1 ]]; then
  echo "Note: $TARGET_USER was added to the docker group. Log out and back in (or run 'newgrp docker') before running 'make doctor' without sudo."
fi
echo "Next steps: run 'make doctor', 'make reproduce', or 'make demo'."
