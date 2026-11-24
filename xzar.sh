#!/usr/bin/env bash
# Build memctl and memvault-mcp for every supported target and drop the
# binaries under ./artifacts/<nix-system>/ so CI can collect them as job
# artifacts.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ARTIFACT_DIR="$SCRIPT_DIR/artifacts"

# ── Progress reporting ──────────────────────────────────────────────────
# Each step below compiles ~1250 crates for a separate target and can go quiet
# for 20+ minutes inside one link-heavy derivation (job 9048 showed a
# 1505 s gap between trace lines, with two more gaps above 1200 s). GitLab
# drops a running job whose runner reports no progress for ~30 min
# (`no_updates_running`), so slow steps run in the background while a
# heartbeat keeps the trace advancing; a genuine hang then shows up as a
# growing elapsed time instead of a silently dropped job. Same contract as
# prebuild.sh's run_logged.
HEARTBEAT_SECONDS=${HEARTBEAT_SECONDS:-60}

log() { echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] $*"; }

run_logged() {
  local label=$1
  shift
  local started=$SECONDS status=0 pid hb
  log "start: ${label}"
  "$@" &
  pid=$!
  (
    while sleep "$HEARTBEAT_SECONDS"; do
      kill -0 "$pid" 2>/dev/null || break
      echo "[$(date -u +%Y-%m-%dT%H:%M:%SZ)] running: ${label} ($((SECONDS - started))s elapsed)"
    done
  ) &
  hb=$!
  wait "$pid" || status=$?
  kill "$hb" 2>/dev/null || true
  wait "$hb" 2>/dev/null || true
  if [ "$status" -ne 0 ]; then
    log "failed: ${label} (status ${status}, $((SECONDS - started))s)"
    return "$status"
  fi
  log "done: ${label} ($((SECONDS - started))s)"
}

# ── Tailwind CSS ────────────────────────────────────────────────────────
(cd "$SCRIPT_DIR/crates/memvault-web" && npm run tailwind:build)

# ── Helpers ─────────────────────────────────────────────────────────────

nix_system_for() {
  case "$1" in
    x86_64-unknown-linux-musl) echo "x86_64-linux" ;;
    aarch64-apple-darwin)      echo "aarch64-darwin" ;;
    x86_64-pc-windows-gnu)     echo "x86_64-windows" ;;
    *) echo "unknown rust target: $1" >&2; exit 1 ;;
  esac
}

stage_binary() {
  local rust_target="$1" bin_src="$2" bin_name="$3"
  local nix_system
  nix_system="$(nix_system_for "$rust_target")"

  if [ ! -f "$bin_src" ]; then
    echo "missing $bin_name binary: $bin_src" >&2
    exit 1
  fi

  local dest="$ARTIFACT_DIR/$nix_system"
  mkdir -p "$dest"
  cp "$bin_src" "$dest/$bin_name"
  chmod +x "$dest/$bin_name"
  echo "✓ staged $dest/$bin_name"
}

stage_memctl_binary() {
  local rust_target="$1"
  local src="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}/dx/memctl/release/web/server"
  local name=memctl
  if [ "$rust_target" = "x86_64-pc-windows-gnu" ]; then
    [ -f "$src.exe" ] && src="$src.exe"
    name=memctl.exe
  fi
  stage_binary "$rust_target" "$src" "$name"
}

mkdir -p "$ARTIFACT_DIR"

# ── Linux (musl) ────────────────────────────────────────────────────────
# libloading (via dioxus→subsecond) emits #[link(name = "dl")] on Linux,
# but musl libc has dlopen/dlsym built-in — no separate libdl exists.
# Provide an empty stub archive so the linker resolves -ldl. The same temporary
# directory also carries tiny fortify compatibility objects for bundled C code
# that was compiled with glibc-style fortify references while targeting static
# musl (notably zstd-sys on CI).
DL_STUB="$(mktemp -d)"
cat > "$DL_STUB/fortify-compat.c" <<'FORTIFY_COMPAT'
typedef __SIZE_TYPE__ size_t;
void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen) {
  (void)destlen;
  unsigned char *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;
  for (size_t i = 0; i < len; i++) d[i] = s[i];
  return dest;
}
void *__memmove_chk(void *dest, const void *src, size_t len, size_t destlen) {
  (void)destlen;
  unsigned char *d = (unsigned char *)dest;
  const unsigned char *s = (const unsigned char *)src;
  if (d < s) {
    for (size_t i = 0; i < len; i++) d[i] = s[i];
  } else {
    for (size_t i = len; i > 0; i--) d[i - 1] = s[i - 1];
  }
  return dest;
}
void *__memset_chk(void *dest, int c, size_t len, size_t destlen) {
  (void)destlen;
  unsigned char *d = (unsigned char *)dest;
  for (size_t i = 0; i < len; i++) d[i] = (unsigned char)c;
  return dest;
}
FORTIFY_COMPAT
cc -c "$DL_STUB/fortify-compat.c" -o "$DL_STUB/fortify-compat.o"
ar rcs "$DL_STUB/libdl.a" "$DL_STUB/fortify-compat.o"
# Force-link the stub archive (-l static=dl): memctl pulls it in anyway via
# libloading's -ldl, but memvault-mcp links no libdl — without the explicit
# flag the fortify shims never make it into its link and zstd's
# `__memcpy_chk` references dangle.
export RUSTFLAGS="${RUSTFLAGS:-} -L $DL_STUB -l static=dl"

# zstd-sys compiles bundled C code during the server build. On the Nix CI
# shell's musl cross toolchain, fortify can leave references such as
# `__memcpy_chk` that are not provided by the static musl link. Disable fortify
# only for this musl artifact build; the native CI build/test path remains
# covered by the default Nix hardening flags.
OLD_HARDENING_DISABLE="${hardeningDisable-}"
export hardeningDisable="${hardeningDisable:-} fortify"
export CFLAGS_x86_64_unknown_linux_musl="${CFLAGS_x86_64_unknown_linux_musl:-} -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"

run_logged "dx build memctl [x86_64-unknown-linux-musl]" \
  dx build --package memctl --release --embed \
  @client --platform web --no-default-features --features web \
  @server --platform server --features embed --target x86_64-unknown-linux-musl

# memvault-mcp shares the musl fortify/libdl workarounds above, so build it
# while that environment is still in effect.
run_logged "cargo build memvault-mcp [x86_64-unknown-linux-musl]" \
  cargo build --release --package memvault-mcp --target x86_64-unknown-linux-musl
stage_binary x86_64-unknown-linux-musl \
  "${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}/x86_64-unknown-linux-musl/release/memvault-mcp" memvault-mcp

rm -rf "$DL_STUB"
unset RUSTFLAGS
unset CFLAGS_x86_64_unknown_linux_musl
if [ -n "$OLD_HARDENING_DISABLE" ]; then
  export hardeningDisable="$OLD_HARDENING_DISABLE"
else
  unset hardeningDisable
fi
unset OLD_HARDENING_DISABLE

stage_memctl_binary x86_64-unknown-linux-musl

# ── macOS (aarch64) ─────────────────────────────────────────────────────
SDKROOT="$(nix build --no-link --print-out-paths "$SCRIPT_DIR#macosx-sdk")"
export SDKROOT

# Shim cargo so dx uses cargo-zigbuild for the macOS and Windows
# cross-compiles. zigbuild handles cc-rs, assembly, and linking via zig's
# built-in cross-compilation — no manual CC/AR wrappers needed.
CARGO_SHIM="$(mktemp -d)"
REAL_CARGO="$(which cargo)"
ZIGBUILD="$(which cargo-zigbuild)"
cat > "$CARGO_SHIM/cargo" <<SHIM
#!/usr/bin/env bash
# Only use zigbuild for apple/darwin/windows targets; pass through for
# wasm/native. dx calls "cargo rustc ..." so we invoke cargo-zigbuild
# directly (it accepts build/rustc/test/run subcommands natively).
use_zig=false
prev=""
# Strip +toolchain args (e.g. +nightly) — cargo-zigbuild doesn't support them.
args=()
for arg in "\$@"; do
  case "\$prev" in
    --target) [[ "\$arg" == *apple* || "\$arg" == *darwin* || "\$arg" == *windows* ]] && use_zig=true ;;
  esac
  case "\$arg" in
    --target=*apple*|--target=*darwin*|--target=*windows*) use_zig=true ;;
    +*) prev="\$arg"; continue ;;
  esac
  prev="\$arg"
  args+=("\$arg")
done
if \$use_zig; then
  CARGO="$REAL_CARGO" exec "$ZIGBUILD" "\${args[@]}"
else
  exec "$REAL_CARGO" "\$@"
fi
SHIM
chmod +x "$CARGO_SHIM/cargo"
export PATH="$CARGO_SHIM:$PATH"

run_logged "dx build memctl [aarch64-apple-darwin]" \
  dx build --package memctl --release --embed \
  @client --platform web --no-default-features --features web \
  @server --platform server --features embed --target aarch64-apple-darwin

stage_memctl_binary aarch64-apple-darwin

run_logged "cargo zigbuild memvault-mcp [aarch64-apple-darwin]" \
  cargo zigbuild --release --package memvault-mcp --target aarch64-apple-darwin
stage_binary aarch64-apple-darwin \
  "${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}/aarch64-apple-darwin/release/memvault-mcp" memvault-mcp

# ── Windows (x86_64) ────────────────────────────────────────────────────
# Cross-compiled via the same zigbuild shim as macOS; zig provides the
# mingw CRT, so no separate Windows SDK is needed.
#
# Rust's std links `synchronization` for WaitOnAddress-based thread parking
# (library/std/src/sys/sync/futex/windows.rs). The rust-mingw component that
# ships that import library is not part of rust-overlay's toolchain, and zig's
# bundled mingw-w64 only carries the `api-ms-win-core-synch-l1-2-0` apiset
# definition, so both the dx server build (redb's declared cdylib) and
# memvault-mcp fail to link with:
#   error: unable to find dynamic system library "synchronization" ...
# Generate the missing import library from the apiset def and hand it to
# rustc; the symbols are exported by api-ms-win-core-synch-l1-2-0.dll on
# Windows 8+, which is exactly what the upstream import library forwards to.
WIN_SYNCH_DIR="$(mktemp -d)"
zig dlltool -m i386:x86-64 \
  -d "$SCRIPT_DIR/ci/windows-gnu/synchronization.def" \
  -l "$WIN_SYNCH_DIR/libsynchronization.a"
export RUSTFLAGS="${RUSTFLAGS:-} -L $WIN_SYNCH_DIR"

run_logged "dx build memctl [x86_64-pc-windows-gnu]" \
  dx build --package memctl --release --embed \
  @client --platform web --no-default-features --features web \
  @server --platform server --features embed --target x86_64-pc-windows-gnu

stage_memctl_binary x86_64-pc-windows-gnu

run_logged "cargo zigbuild memvault-mcp [x86_64-pc-windows-gnu]" \
  cargo zigbuild --release --package memvault-mcp --target x86_64-pc-windows-gnu
stage_binary x86_64-pc-windows-gnu \
  "${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}/x86_64-pc-windows-gnu/release/memvault-mcp.exe" memvault-mcp.exe

unset RUSTFLAGS
rm -rf "$WIN_SYNCH_DIR"

export PATH="${PATH#"$CARGO_SHIM:"}"
rm -rf "$CARGO_SHIM"

echo
echo "✓ artifacts ready under $ARTIFACT_DIR/"
find "$ARTIFACT_DIR" -type f
