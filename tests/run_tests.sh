#!/usr/bin/env bash
set -euo pipefail

# Zero-Rust end-to-end test suite for Judecca FIR (judeccaFIR).
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
JUDECCA="${JUDECCA_BIN:-$ROOT/judeccaFIR}"

if [ ! -x "$JUDECCA" ]; then
  echo "ERROR: judeccaFIR binary not found at: $JUDECCA" >&2
  echo "Download v1.0.0 seed with: make download-seed (or set JUDECCA_BIN=/path/to/judeccaFIR)" >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/judecca_fir_test.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

echo "[1/13] --version"
VER="$("$JUDECCA" --version)"
echo "  $VER"
case "$VER" in
  judeccaFIR\ *) ;;
  *) echo "FAIL: unexpected version string: $VER" >&2; exit 1 ;;
esac

echo "[2/13] check --json & fmt & init"
cat > "$WORK/t42.jds" << 'JDS'
word u8;

fn mix(a: word, b: word) -> word {
    return (a + b * 2) % 251;
}

fn main() -> word {
    return mix(8, 17);
}
JDS
JSON="$("$JUDECCA" check "$WORK/t42.jds" --json)"
echo "  $JSON"
echo "$JSON" | grep -q '"ok":true'
"$JUDECCA" fmt "$WORK/t42.jds" >/dev/null
"$JUDECCA" init "$WORK/starter" >/dev/null
test -f "$WORK/starter/src/main.jds"

echo "[3/13] Personal Forge (FIRF1) dual-layer .j9 seal/unseal (Builder A vs Builder B)"
printf '%%u8;\n:main<> -> word { 77; };\n' > "$WORK/real.jud"
printf '%%u8;\n:main<> -> word { 13; };\n' > "$WORK/decoy.jud"
SEED_A="$(printf '%064d' 0 | tr '0' '1')"
SEED_B="$(printf '%064d' 0 | tr '0' '2')"
"$JUDECCA" forge-seal "$WORK/real.jud" "$WORK/decoy.jud" "$SEED_A" "$WORK/sealed.j9"
"$JUDECCA" forge-unseal "$WORK/sealed.j9" "$SEED_A" "$WORK/unsealed_a.jud"
"$JUDECCA" forge-unseal "$WORK/sealed.j9" "$SEED_B" "$WORK/unsealed_b.jud"
grep -q "77" "$WORK/unsealed_a.jud"
grep -q "13" "$WORK/unsealed_b.jud"

echo "[4/13] Pure JUDECCA Galaga (--with-stdlib, 0 lines of C)"
"$JUDECCA" build "$ROOT/examples/galaga.jds" --with-stdlib --function main -o "$WORK/galaga"
set +e; FIR_GUI_HEADLESS=1 JUDECCA_GUI_MAX_FRAMES=10 "$WORK/galaga"; RC_G=$?; set -e; test "$RC_G" -eq 0 -o "$RC_G" -eq 200
echo "  galaga ELF64 OK ($(ls -lh "$WORK/galaga" | awk '{print $5}'))"

echo "[5/13] FIR2 Shield Linux ELF64"
"$JUDECCA" build "$WORK/t42.jds" --fir -o "$WORK/t42_fir"
set +e
"$WORK/t42_fir"
RC=$?
set -e
test "$RC" -eq 42
echo "  t42_fir exit=$RC PASS"

echo "[6/13] FIR2 Shield Windows PE32+ (.exe)"
"$JUDECCA" build "$WORK/t42.jds" --fir --target windows-x86_64 -o "$WORK/t42_fir.exe"
head -c 2 "$WORK/t42_fir.exe" | grep -q "MZ"
echo "  t42_fir.exe PE64 header PASS"

echo "[7/13] FIRL: 2-of-2 server lease (ON=42 / OFF=denied)"
KEY="$(printf '%02x' $(seq 1 32))"
PORT=19489
"$JUDECCA" firl-serve --bind "127.0.0.1:$PORT" --key-hex "$KEY" --max-requests 1 >/dev/null 2>&1 &
SRV_PID=$!
sleep 0.3
"$JUDECCA" build "$WORK/t42.jds" --fir --fir-lease "127.0.0.1:$PORT" --fir-key-hex "$KEY" -o "$WORK/t42_lease"
set +e
"$WORK/t42_lease"
RC_ON=$?
wait "$SRV_PID" 2>/dev/null || true
"$WORK/t42_lease"
RC_OFF=$?
set -e
test "$RC_ON" -eq 42
test "$RC_OFF" -ne 42
echo "  firl-lease ON=$RC_ON OFF=$RC_OFF PASS"

echo "[8/13] Rust-free self-rebuild fixed-point (v1 -> v2 -> v3, sha256(v2)==sha256(v3))"
"$JUDECCA" selfc build-standalone "$WORK/judecca-v2" \
  --self-dir "$ROOT/compiler-self" --driver-c "$ROOT/runtime/selfhost_driver.c" >/dev/null
"$WORK/judecca-v2" selfc build-standalone "$WORK/judecca-v3" \
  --self-dir "$ROOT/compiler-self" --driver-c "$ROOT/runtime/selfhost_driver.c" >/dev/null
SHA2="$(sha256sum "$WORK/judecca-v2" | awk '{print $1}')"
SHA3="$(sha256sum "$WORK/judecca-v3" | awk '{print $1}')"
test "$SHA2" = "$SHA3"
echo "  sha256(v2)==sha256(v3)=$SHA2 PASS"

echo "[9/13] Zero-Rust Package Manager (pkg init/add/build/run/lockfile tamper/remove)"
PKG_BIN="$WORK/judecca-v3"
mkdir -p "$WORK/pkg_test/mymath" "$WORK/pkg_test/myapp"
(cd "$WORK/pkg_test/mymath" && "$PKG_BIN" pkg init mymath >/dev/null)
rm "$WORK/pkg_test/mymath/src/main.jds"
cat > "$WORK/pkg_test/mymath/src/lib.jds" << 'JDS'
word u8;
fn triple(x: word) -> word {
    return x * 3;
}
JDS
(cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg init myapp >/dev/null)
(cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg add mymath ../mymath >/dev/null)
cat > "$WORK/pkg_test/myapp/src/main.jds" << 'JDS'
word u8;
fn main() -> word {
    return triple(14);
}
JDS
(cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg build --fir -o myapp_fir >/dev/null)
set +e
"$WORK/pkg_test/myapp/myapp_fir"
RC_PKG=$?
set -e
test "$RC_PKG" -eq 42
(cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg list | grep -q "mymath")
sed -i 's/^mymath = "[^"]*"/mymath = "deadbeefcafebabe"/' "$WORK/pkg_test/myapp/judecca.lock"
grep -q '^mymath = "deadbeefcafebabe"$' "$WORK/pkg_test/myapp/judecca.lock"
if (cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg install >/dev/null 2>&1); then
  echo "FAIL: tampered lockfile should have been rejected" >&2; exit 1
fi
(cd "$WORK/pkg_test/myapp" && "$PKG_BIN" pkg remove mymath >/dev/null)
echo "  pkg init/add/build(--fir=42)/tamper-reject/remove PASS"

echo "[10/13] JSON Parser/Serializer + HTTP/1.1 Server/Client (0% Rust)"
cat > "$WORK/http_srv.jds" << 'JDS'
word u64;
fn main() -> word {
    let srv = http_listen(18742);
    http_accept_reply(srv, 200, "{\"ans\":42,\"ok\":1}");
    http_close(srv);
    return 0;
}
JDS
"$PKG_BIN" build "$WORK/http_srv.jds" --with-stdlib --function main -o "$WORK/http_srv"
"$PKG_BIN" build "$ROOT/examples/http_json_demo.jds" --with-stdlib --function main --print-result -o "$WORK/http_json_demo"
"$WORK/http_srv" &
HSRV_PID=$!
sleep 0.2
OUT_HTTP="$("$WORK/http_json_demo")"
wait "$HSRV_PID" 2>/dev/null || true
test "$OUT_HTTP" = "42"
echo "  JSON + HTTP/1.1 round-trip = $OUT_HTTP PASS"

echo "[11/13] Multithreading (4 OS threads) + Atomics + Bounded MPMC Channels"
cat > "$WORK/mt.jds" << 'JDS'
word u64;
fn worker(id: word) -> word {
    let cnt: word = id / 1000;
    let ch: word = (id / 10) % 100;
    let idx: word = id % 10;
    atomic_add(cnt, 10);
    chan_send(ch, idx + 1);
    return idx + 100;
}
fn main() -> word {
    let cnt: word = atomic_new(0);
    let ch: word = chan_new(8);
    let base: word = cnt * 1000 + ch * 10;
    let t0: word = thread_spawn(worker, base + 0);
    let t1: word = thread_spawn(worker, base + 1);
    let t2: word = thread_spawn(worker, base + 2);
    let t3: word = thread_spawn(worker, base + 3);
    let s: word = chan_recv(ch) + chan_recv(ch) + chan_recv(ch) + chan_recv(ch);
    let r: word = thread_join(t0) + thread_join(t1) + thread_join(t2) + thread_join(t3);
    let total: word = atomic_load(cnt) + s;
    if r == 406 { return total; } else { return 99; }
}
JDS
"$PKG_BIN" build "$WORK/mt.jds" --with-stdlib --function main -o "$WORK/mt_bin"
set +e
"$WORK/mt_bin"
RC_MT=$?
set -e
test "$RC_MT" -eq 50
echo "  4-thread + atomic + chan exit=$RC_MT PASS"

echo "[12/13] ARM64 Linux ELF64 & Apple Silicon macOS Mach-O 64-bit (--fir --target)"
"$PKG_BIN" build "$WORK/t42.jds" --fir --target aarch64-linux -o "$WORK/t42_arm64_linux"
"$PKG_BIN" build "$WORK/t42.jds" --fir --target aarch64-macos -o "$WORK/t42_arm64_macos"
file "$WORK/t42_arm64_linux" | grep -q "ARM aarch64"
file "$WORK/t42_arm64_macos" | grep -q "Mach-O 64-bit arm64"
echo "  aarch64-linux ELF64 & aarch64-macos Mach-O PASS"

echo "[13/13] Zero-Rust Package Registry Server & Client (pkg serve/publish/search/add)"
mkdir -p "$WORK/reg_srv" "$WORK/reg_pub/regmath" "$WORK/reg_app/regapp"
"$PKG_BIN" pkg serve --bind 127.0.0.1:19457 --dir "$WORK/reg_srv" --token testtok >/dev/null 2>&1 &
REG_PID=$!
sleep 0.25
(cd "$WORK/reg_pub/regmath" && "$PKG_BIN" pkg init regmath >/dev/null)
rm "$WORK/reg_pub/regmath/src/main.jds"
cat > "$WORK/reg_pub/regmath/src/lib.jds" << 'JDS'
word u8;
fn triple(x: word) -> word { return x * 3; }
JDS
(cd "$WORK/reg_pub/regmath" && "$PKG_BIN" pkg publish --registry http://127.0.0.1:19457 --token testtok >/dev/null)
"$PKG_BIN" pkg search math --registry http://127.0.0.1:19457 | grep -q "regmath"
(cd "$WORK/reg_app/regapp" && "$PKG_BIN" pkg init regapp >/dev/null)
(cd "$WORK/reg_app/regapp" && JUDECCA_REGISTRY=http://127.0.0.1:19457 "$PKG_BIN" pkg add regmath >/dev/null)
cat > "$WORK/reg_app/regapp/src/main.jds" << 'JDS'
word u8;
fn main() -> word { return triple(14); }
JDS
(cd "$WORK/reg_app/regapp" && "$PKG_BIN" pkg build --fir -o regapp_fir >/dev/null)
set +e
"$WORK/reg_app/regapp/regapp_fir"
RC_REG=$?
kill "$REG_PID" 2>/dev/null || true
wait "$REG_PID" 2>/dev/null || true
set -e
test "$RC_REG" -eq 42
echo "  pkg serve/publish/search/add(--fir=42) PASS"

echo "ALL 13 ZERO-RUST TESTS PASSED!"
