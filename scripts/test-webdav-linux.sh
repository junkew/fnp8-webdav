#!/usr/bin/env bash
# ==============================================================================
# ECM Gateway — Linux WebDAV Verification, Folder Tree & Chunked Benchmark
# ==============================================================================
# Portable Bash + curl test suite for Linux (Ubuntu/RHEL/Alpine/WSL2) & macOS.
# Verifies:
#   - RFC 4918 WebDAV CRUD, If-None-Match (304), COPY, LOCK+If+PUT+UNLOCK
#   - Linux desktop/mount quirk probes (davfs2 401 Basic-first challenge,
#     trailing-slash collection hrefs, RFC 1123 GMT dates, GNOME .goutputstream-*
#     atomic save + MOVE, KDE .directory junk filter, no desktop.ini leakage)
#   - 3-level dummy folder hierarchy with UTF-8 demo .txt files in all leaf
#     folders + recursive PROPFIND walk + SHA-256 readback verification
#   - Nextcloud/ownCloud-style /dav/uploads/{user}/{transfer-id} chunked uploads
#     (default: 55 MiB payload in 11 x 5 MiB chunks) + SHA-256 download + Range 206
#
# Examples:
#   export ECM_WEBDAV_TOKEN="ecm_dav_..."
#   ./scripts/test-webdav-linux.sh --base-url https://localhost:8443 --user jdoe --ca-cert ~/.ecm-gateway-certs/ecm-gateway-dev.cer
#   ./scripts/test-webdav-linux.sh --user jdoe --size-mb 55 --chunk-mb 5 --parallel 2 --keep -k
#
# Alternative Linux WebDAV tools:
#   rclone   : rclone copy file.bin :webdav:/Archive --webdav-url https://localhost:8443/ --webdav-vendor other --webdav-user jdoe --webdav-pass "$(rclone obscure "$ECM_WEBDAV_TOKEN")"
#   cadaver  : cadaver https://localhost:8443/
#   davfs2   : sudo mount -t davfs https://localhost:8443/ /mnt/ecm
#   GNOME    : gio mount davs://jdoe@localhost:8443/
# ==============================================================================

set -euo pipefail

BASE_URL="${ECM_BASE_URL:-https://localhost:8443}"
USER_ID="${ECM_USER:-jdoe}"
TOKEN="${ECM_WEBDAV_TOKEN:-}"
PASSWORD="${ECM_PASSWORD:-}"
AUTH_MODE="auto"       # auto | basic | bearer | none
CA_CERT="${ECM_CA_CERT:-}"
INSECURE=0
SIZE_MB=55
CHUNK_MB=5
PARALLEL=1
DEST_STYLE="direct"    # direct | nextcloud
FOLDER_NAME=""
KEEP_REMOTE=0
SKIP_LARGE=0

usage() {
  cat <<'EOF'
Usage: ./scripts/test-webdav-linux.sh [options]

Options:
  --base-url URL        Gateway HTTPS base URL (default: https://localhost:8443)
  --user USER           WebDAV username / staging owner (default: jdoe)
  --token TOKEN         51-char ecm_dav_... Ghost Token or Keycloak Bearer JWT
                        (recommended: export ECM_WEBDAV_TOKEN instead of passing on CLI)
  --password PASS       Basic password for basic-passthrough mode (or env ECM_PASSWORD)
  --auth-mode MODE      auto | basic | bearer | none (default: auto)
  --ca-cert PATH        Path to trusted CA/dev cert PEM (e.g. ecm-gateway-dev.cer)
  -k, --insecure        Disable TLS certificate verification (curl -k)
  --size-mb N           Large chunked upload payload size in MiB (default: 55)
  --chunk-mb N          Chunk size in MiB (default: 5)
  --parallel N          Concurrent chunk PUT workers, 1..4 (default: 1)
  --dest-style STYLE    direct (/folder/file) | nextcloud (/dav/files/user/folder/file)
  --folder NAME         Remote test folder name (default: Linux-WebDAV-Test-<timestamp>)
  --keep                Do not DELETE remote test folder after verification
  --skip-large          Run only smoke, quirk & folder-tree tests (skip 55 MiB benchmark)
  -h, --help            Show this help and alternative Linux WebDAV tool tips

Other Linux WebDAV CLI / Mount Tools:
  - rclone  : Fast HTTPS WebDAV copy/sync (--webdav-url https://localhost:8443/ --webdav-vendor other)
  - cadaver : Interactive WebDAV CLI (ls, put, get, mkcol, lock, unlock, propget)
  - davfs2  : Kernel filesystem mount (/mnt/ecm) for Linux apps and shell scripts
  - gio     : Desktop GVFS mount (gio mount davs://user@host:8443/)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --base-url)    BASE_URL="$2"; shift 2 ;;
    --user)        USER_ID="$2"; shift 2 ;;
    --token)       TOKEN="$2"; shift 2 ;;
    --password)    PASSWORD="$2"; shift 2 ;;
    --auth-mode)   AUTH_MODE="$2"; shift 2 ;;
    --ca-cert)     CA_CERT="$2"; shift 2 ;;
    -k|--insecure) INSECURE=1; shift ;;
    --size-mb)     SIZE_MB="$2"; shift 2 ;;
    --chunk-mb)    CHUNK_MB="$2"; shift 2 ;;
    --parallel)    PARALLEL="$2"; shift 2 ;;
    --dest-style)  DEST_STYLE="$2"; shift 2 ;;
    --folder)      FOLDER_NAME="$2"; shift 2 ;;
    --keep)        KEEP_REMOTE=1; shift ;;
    --skip-large)  SKIP_LARGE=1; shift ;;
    -h|--help)     usage; exit 0 ;;
    *)             echo "Unknown option: $1" >&2; usage; exit 2 ;;
  esac
done

BASE_URL="${BASE_URL%/}"
if [[ -z "$FOLDER_NAME" ]]; then
  FOLDER_NAME="Linux-WebDAV-Test-$(date +%Y%m%d-%H%M%S)"
fi

for cmd in curl dd sha256sum mktemp awk date tr sed grep; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required Linux tool '$cmd' not found on PATH." >&2
    exit 2
  fi
done

if (( PARALLEL < 1 || PARALLEL > 4 )); then
  echo "ERROR: --parallel must be between 1 and 4." >&2
  exit 2
fi

if [[ "$AUTH_MODE" != "none" && -z "$TOKEN" && -z "$PASSWORD" ]]; then
  if [[ -t 0 ]]; then
    read -r -s -p "Paste ECM Ghost Token (ecm_dav_...), Bearer JWT, or password for '$USER_ID': " TOKEN
    echo ""
  else
    echo "ERROR: set ECM_WEBDAV_TOKEN / ECM_PASSWORD or pass --auth-mode none." >&2
    exit 2
  fi
fi

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/ecm-dav-linux.XXXXXX")"
CURL_CFG="$WORKDIR/curl.cfg"
CURL_NOAUTH_CFG="$WORKDIR/curl-noauth.cfg"
chmod 700 "$WORKDIR"
touch "$CURL_CFG" "$CURL_NOAUTH_CFG"
chmod 600 "$CURL_CFG" "$CURL_NOAUTH_CFG"

cleanup() {
  rm -rf "$WORKDIR"
}
trap cleanup EXIT

{
  echo "silent"
  echo "show-error"
  if [[ "$INSECURE" -eq 1 ]]; then
    echo "insecure"
  elif [[ -n "$CA_CERT" ]]; then
    echo "cacert = \"$CA_CERT\""
  fi
} > "$CURL_NOAUTH_CFG"

{
  cat "$CURL_NOAUTH_CFG"
  echo "user-agent = \"ECM-Linux-WebDAV-Suite/1.1 (curl)\""

  effective_mode="$AUTH_MODE"
  if [[ "$effective_mode" == "auto" ]]; then
    if [[ -n "$TOKEN" ]]; then
      if [[ "$TOKEN" == ecm_dav_* ]]; then
        effective_mode="basic"
      else
        effective_mode="bearer"
      fi
    elif [[ -n "$PASSWORD" ]]; then
      effective_mode="basic"
    else
      effective_mode="none"
    fi
  fi

  case "$effective_mode" in
    basic)
      secret="${TOKEN:-$PASSWORD}"
      echo "user = \"${USER_ID}:${secret}\""
      ;;
    bearer)
      echo "header = \"Authorization: Bearer ${TOKEN}\""
      ;;
    none)
      ;;
    *)
      echo "ERROR: invalid --auth-mode '$effective_mode'" >&2
      exit 2
      ;;
  esac
} > "$CURL_CFG"

now_ms() {
  local ts
  ts="$(date +%s%3N 2>/dev/null || true)"
  if [[ "$ts" =~ ^[0-9]+$ ]]; then
    echo "$ts"
  else
    echo "$(( $(date +%s) * 1000 ))"
  fi
}

calc_mbps() {
  local bytes="$1"
  local ms="$2"
  awk -v b="$bytes" -v t="$ms" 'BEGIN { if (t <= 0) t = 1; printf "%.2f", (b / 1048576.0) / (t / 1000.0) }'
}

url_encode_path() {
  # Encodes spaces and UTF-8 non-ASCII bytes (e.g. café -> %C3%A9) while preserving '/' separators
  printf '%s' "$1" | LC_ALL=C awk '
    BEGIN {
      for (i = 0; i < 256; i++) ord[sprintf("%c", i)] = i
    }
    {
      out = ""
      for (i = 1; i <= length($0); i++) {
        c = substr($0, i, 1)
        if (c ~ /^[A-Za-z0-9._~\/-]$/) {
          out = out c
        } else {
          out = out sprintf("%%%02X", ord[c])
        }
      }
      printf "%s", out
    }
  '
}

PASS_COUNT=0
FAIL_COUNT=0

pass() {
  PASS_COUNT=$((PASS_COUNT + 1))
  printf "  [PASS] %s\n" "$1"
}

fail() {
  FAIL_COUNT=$((FAIL_COUNT + 1))
  printf "  [FAIL] %s\n" "$1" >&2
  exit 1
}

assert_status() {
  local actual="$1"
  local expected="$2"
  local label="$3"
  if [[ "$actual" != "$expected" ]]; then
    fail "$label (expected HTTP $expected, got HTTP $actual)"
  fi
}

get_header() {
  local file="$1"
  local name="$2"
  grep -i "^${name}:" "$file" | head -n 1 | sed -E 's/^[^:]+:[[:space:]]*//' | tr -d '\r'
}

echo "========================================================================"
echo "ECM Gateway Linux WebDAV Verification, Folder Tree & Chunked Benchmark"
echo "  Base URL    : $BASE_URL"
echo "  User        : $USER_ID"
echo "  Test Folder : /$FOLDER_NAME"
echo "  Chunk Plan  : ${SIZE_MB} MiB payload in ${CHUNK_MB} MiB chunks (parallel=$PARALLEL, dest=$DEST_STYLE)"
echo "  Host Kernel : $(uname -srm)"
echo "  curl        : $(curl --version | head -n 1)"
echo "========================================================================"

SUITE_START_MS="$(now_ms)"

# ------------------------------------------------------------------------------
# T1: OPTIONS / + Linux davfs2/cadaver 401 Basic-First Challenge Probe
# ------------------------------------------------------------------------------
echo ""
echo "[T1] OPTIONS / & Linux davfs2/libneon 401 auth-challenge check"
t0="$(now_ms)"
hdr="$WORKDIR/t1.hdr"
code="$(curl -K "$CURL_CFG" -X OPTIONS -D "$hdr" -o /dev/null -w '%{http_code}' "$BASE_URL/")"
t1="$(now_ms)"
assert_status "$code" "200" "OPTIONS /"
dav_hdr="$(get_header "$hdr" "DAV")"
oc_chunked="$(get_header "$hdr" "OC-Chunked")"
upload_prefix="$(get_header "$hdr" "X-ECM-Chunked-Upload-Prefix")"
[[ "$dav_hdr" == *"1"* ]] || fail "OPTIONS / missing DAV header (got '$dav_hdr')"
[[ "$oc_chunked" == "1" ]] || fail "OPTIONS / missing OC-Chunked: 1 (got '$oc_chunked')"
pass "OPTIONS / -> 200 in $((t1 - t0)) ms (DAV='$dav_hdr', OC-Chunked=$oc_chunked, prefix=$upload_prefix)"

# Verify davfs2/neon gets clean Basic challenge on unauthenticated 401 (no Bearer before Basic)
if [[ "$AUTH_MODE" != "none" ]]; then
  davfs_hdr="$WORKDIR/t1-davfs401.hdr"
  davfs_code="$(curl -K "$CURL_NOAUTH_CFG" -A "davfs2/1.7.0 neon/0.33.0" -X PROPFIND -H "Depth: 0" -D "$davfs_hdr" -o /dev/null -w '%{http_code}' "$BASE_URL/")"
  if [[ "$davfs_code" == "401" ]]; then
    first_www="$(get_header "$davfs_hdr" "WWW-Authenticate")"
    if [[ "$first_www" == Basic* ]]; then
      pass "davfs2/neon unauthenticated 401 -> clean Basic-first challenge ('$first_www')"
    else
      fail "davfs2/neon 401 sent non-Basic first challenge: '$first_www'"
    fi
  else
    pass "Unauthenticated probe returned HTTP $davfs_code (dev service-account mode)"
  fi
fi

# ------------------------------------------------------------------------------
# T2: PROPFIND / (Depth: 1) + RFC 1123 GMT & trailing-slash href checks
# ------------------------------------------------------------------------------
echo ""
echo "[T2] PROPFIND / (Depth: 1) & Linux XML/date compliance"
t0="$(now_ms)"
body="$WORKDIR/t2.xml"
code="$(curl -K "$CURL_CFG" -X PROPFIND -H "Depth: 1" -o "$body" -w '%{http_code}' "$BASE_URL/")"
t1="$(now_ms)"
assert_status "$code" "207" "PROPFIND /"
grep -qi "multistatus" "$body" || fail "PROPFIND / did not return WebDAV multistatus XML"
entries="$(grep -o '<D:response>' "$body" | wc -l | tr -d ' ')"
grep -q 'GMT</D:getlastmodified>' "$body" || fail "PROPFIND / missing RFC 1123 GMT getlastmodified (required by davfs2)"
if grep -qi 'desktop\.ini</D:href>' "$body"; then
  fail "PROPFIND / leaked desktop.ini into Linux directory listing"
fi
pass "PROPFIND / -> 207 in $((t1 - t0)) ms ($entries entries, GMT dates OK, zero desktop.ini leakage)"

# ------------------------------------------------------------------------------
# T3: MKCOL /{folder}
# ------------------------------------------------------------------------------
echo ""
echo "[T3] MKCOL /$FOLDER_NAME"
t0="$(now_ms)"
code="$(curl -K "$CURL_CFG" -X MKCOL -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME")"
t1="$(now_ms)"
assert_status "$code" "201" "MKCOL /$FOLDER_NAME"
pass "MKCOL /$FOLDER_NAME -> 201 in $((t1 - t0)) ms"

# ------------------------------------------------------------------------------
# T4: Small File CRUD, 304 Cache, COPY, davfs2 LOCK+PUT, GNOME Atomic Save & KDE .directory
# ------------------------------------------------------------------------------
echo ""
echo "[T4] Small file CRUD & Linux client patterns (davfs2 LOCK+If+PUT, GNOME atomic save, KDE .directory, 304, COPY)"
smoke_file="$WORKDIR/linux-smoke.txt"
printf "ECM Gateway Linux WebDAV smoke test — %s\n" "$(date -u +%FT%TZ)" > "$smoke_file"
smoke_sha="$(sha256sum "$smoke_file" | awk '{print $1}')"
smoke_len="$(wc -c < "$smoke_file" | tr -d ' ')"

t0="$(now_ms)"
code="$(curl -K "$CURL_CFG" -X PUT --data-binary "@$smoke_file" -H "Content-Type: text/plain; charset=utf-8" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
t1="$(now_ms)"
assert_status "$code" "201" "PUT linux-smoke.txt"
pass "PUT linux-smoke.txt (${smoke_len}B) -> 201 in $((t1 - t0)) ms"

hdr="$WORKDIR/t4-head.hdr"
code="$(curl -K "$CURL_CFG" -I -D "$hdr" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "200" "HEAD linux-smoke.txt"
smoke_etag="$(get_header "$hdr" "ETag")"
pass "HEAD linux-smoke.txt -> 200 (Content-Length=$(get_header "$hdr" "Content-Length"), ETag=$smoke_etag)"

# Conditional GET (If-None-Match -> 304 Not Modified, used by davfs2 & rclone caching)
if [[ -n "$smoke_etag" ]]; then
  code="$(curl -K "$CURL_CFG" -H "If-None-Match: $smoke_etag" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
  assert_status "$code" "304" "GET If-None-Match 304"
  pass "GET If-None-Match -> 304 Not Modified (ETag caching OK)"
fi

dl_smoke="$WORKDIR/linux-smoke-dl.txt"
code="$(curl -K "$CURL_CFG" -o "$dl_smoke" -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "200" "GET linux-smoke.txt"
dl_sha="$(sha256sum "$dl_smoke" | awk '{print $1}')"
[[ "$dl_sha" == "$smoke_sha" ]] || fail "GET linux-smoke.txt SHA-256 mismatch ($dl_sha != $smoke_sha)"
pass "GET linux-smoke.txt -> 200 (SHA-256 verified: ${dl_sha:0:16}...)"

# davfs2 pattern: LOCK -> PUT with If: (<token>) -> UNLOCK
lock_xml='<?xml version="1.0" encoding="utf-8"?><D:lockinfo xmlns:D="DAV:"><D:lockscope><D:exclusive/></D:lockscope><D:locktype><D:write/></D:locktype><D:owner><D:href>linux-davfs2</D:href></D:owner></D:lockinfo>'
lock_hdr="$WORKDIR/t4-lock.hdr"
code="$(curl -K "$CURL_CFG" -X LOCK -H "Content-Type: application/xml" -H "Timeout: Second-120" --data "$lock_xml" -D "$lock_hdr" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "200" "LOCK linux-smoke.txt"
lock_token="$(get_header "$lock_hdr" "Lock-Token")"
[[ -n "$lock_token" ]] || fail "LOCK response missing Lock-Token header"

smoke_v2="$WORKDIR/linux-smoke-v2.txt"
printf "ECM Gateway Linux WebDAV locked write v2 — %s\n" "$(date -u +%FT%TZ)" > "$smoke_v2"
code="$(curl -K "$CURL_CFG" -X PUT --data-binary "@$smoke_v2" -H "Content-Type: text/plain; charset=utf-8" -H "If: ($lock_token)" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
if [[ "$code" != "200" && "$code" != "201" && "$code" != "204" ]]; then
  fail "davfs2 locked PUT with If: ($lock_token) returned HTTP $code"
fi
code="$(curl -K "$CURL_CFG" -X UNLOCK -H "Lock-Token: $lock_token" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "204" "UNLOCK linux-smoke.txt"
pass "davfs2 LOCK -> PUT (If: $lock_token) -> UNLOCK -> 204"

# Server-side COPY + MOVE + DELETE
code="$(curl -K "$CURL_CFG" -X COPY -H "Destination: $BASE_URL/$FOLDER_NAME/linux-smoke-copy.txt" -H "Overwrite: T" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "201" "COPY linux-smoke.txt"
code="$(curl -K "$CURL_CFG" -X MOVE -H "Destination: $BASE_URL/$FOLDER_NAME/linux-smoke-renamed.txt" -H "Overwrite: T" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke.txt")"
assert_status "$code" "201" "MOVE linux-smoke.txt"
code="$(curl -K "$CURL_CFG" -X DELETE -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke-renamed.txt")"
assert_status "$code" "204" "DELETE linux-smoke-renamed.txt"
code="$(curl -K "$CURL_CFG" -X DELETE -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/linux-smoke-copy.txt")"
assert_status "$code" "204" "DELETE linux-smoke-copy.txt"
pass "COPY -> MOVE -> DELETE lifecycle verified"

# GNOME/GTK atomic save pattern: PUT .goutputstream-* -> MOVE -> GET -> DELETE
gnome_tmp="$WORKDIR/gnome-atomic.txt"
printf "GNOME gvfsd-dav atomic temp-file save test\n" > "$gnome_tmp"
gnome_sha="$(sha256sum "$gnome_tmp" | awk '{print $1}')"
code="$(curl -K "$CURL_CFG" -X PUT --data-binary "@$gnome_tmp" -H "Content-Type: text/plain" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/.goutputstream-TEST01")"
assert_status "$code" "201" "GNOME PUT .goutputstream-TEST01"
code="$(curl -K "$CURL_CFG" -X MOVE -H "Destination: $BASE_URL/$FOLDER_NAME/gnome-atomic.txt" -H "Overwrite: T" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/.goutputstream-TEST01")"
assert_status "$code" "201" "GNOME MOVE .goutputstream-TEST01 -> gnome-atomic.txt"
gnome_dl="$WORKDIR/gnome-atomic-dl.txt"
code="$(curl -K "$CURL_CFG" -o "$gnome_dl" -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/gnome-atomic.txt")"
assert_status "$code" "200" "GNOME GET gnome-atomic.txt"
[[ "$(sha256sum "$gnome_dl" | awk '{print $1}')" == "$gnome_sha" ]] || fail "GNOME atomic save SHA-256 mismatch"
code="$(curl -K "$CURL_CFG" -X DELETE -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/gnome-atomic.txt")"
assert_status "$code" "204" "DELETE gnome-atomic.txt"
pass "GNOME/GTK atomic save (.goutputstream-* -> MOVE -> GET SHA-256) works with zero data loss"

# KDE Dolphin .directory silent-junk filter check
code="$(curl -K "$CURL_CFG" -X PUT --data "[Desktop Entry]\nIcon=folder\n" -H "Content-Type: text/plain" -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/.directory")"
if [[ "$code" != "200" && "$code" != "201" && "$code" != "204" ]]; then
  fail "KDE .directory PUT expected silent 200/201/204, got HTTP $code"
fi
pf_kde="$WORKDIR/t4-kde.xml"
code="$(curl -K "$CURL_CFG" -X PROPFIND -H "Depth: 1" -o "$pf_kde" -w '%{http_code}' "$BASE_URL/$FOLDER_NAME")"
assert_status "$code" "207" "PROPFIND after KDE .directory PUT"
if grep -q '\.directory</D:href>' "$pf_kde"; then
  fail "KDE .directory leaked into PROPFIND listing"
fi
pass "KDE Dolphin .directory junk silently absorbed (absent from PROPFIND)"

# ------------------------------------------------------------------------------
# T5: Dummy 3-Level Folder Hierarchy + Demo .txt Files in All Leaf Folders
# ------------------------------------------------------------------------------
echo ""
echo "[T5] Dummy 3-level folder hierarchy + demo .txt files in leaf folders"
TREE_START_MS="$(now_ms)"
TREE_ROOT="$FOLDER_NAME/Demo-Structuur"

TREE_DIRS=(
  "$TREE_ROOT"
  "$TREE_ROOT/Afdeling-A"
  "$TREE_ROOT/Afdeling-A/Project-2026"
  "$TREE_ROOT/Afdeling-A/Project-2026/01-Intake"
  "$TREE_ROOT/Afdeling-A/Project-2026/02-Beoordeling"
  "$TREE_ROOT/Afdeling-B"
  "$TREE_ROOT/Afdeling-B/Archief"
  "$TREE_ROOT/Afdeling-B/Archief/2025"
  "$TREE_ROOT/Afdeling-B/Werkmap"
)

for d in "${TREE_DIRS[@]}"; do
  enc="$(url_encode_path "$d")"
  code="$(curl -K "$CURL_CFG" -X MKCOL -o /dev/null -w '%{http_code}' "$BASE_URL/$enc")"
  assert_status "$code" "201" "MKCOL /$d"
done
pass "Created ${#TREE_DIRS[@]} nested folders (3 levels deep under /$TREE_ROOT)"

# Leaf demo .txt files (includes UTF-8 spaces & accented characters)
LEAF_FILES=(
  "$TREE_ROOT/Afdeling-A/Project-2026/01-Intake/intake-formulier.txt|Zaak Z-2026-1001 - Intakeformulier aangemaakt vanaf Linux WebDAV."
  "$TREE_ROOT/Afdeling-A/Project-2026/01-Intake/klantvraag-samenvatting.txt|Samenvatting aanvraag: migratie archiefmap naar IBM FileNet P8 5.7."
  "$TREE_ROOT/Afdeling-A/Project-2026/01-Intake/notitie-café 01.txt|UTF-8 test met spatie en accent (café / één / dossier) vanaf Linux."
  "$TREE_ROOT/Afdeling-A/Project-2026/02-Beoordeling/beoordeling-concept.txt|Conceptbeoordeling dossier 2026 - status: in behandeling."
  "$TREE_ROOT/Afdeling-A/Project-2026/02-Beoordeling/advies-juridisch.txt|Juridisch advies: bewaartermijn 10 jaar conform MDTO."
  "$TREE_ROOT/Afdeling-B/Archief/2025/jaarverslag-2025.txt|Afgesloten jaarverslag 2025 - alleen-lezen referentietekst."
  "$TREE_ROOT/Afdeling-B/Archief/2025/audit-log-uittreksel.txt|Audit uittreksel 2025: 100% integriteit gecontroleerd."
  "$TREE_ROOT/Afdeling-B/Werkmap/werkinstructie-linux.txt|Linux WebDAV instructie: curl, rclone, davfs2 en cadaver met ecm_dav_ Ghost-token."
  "$TREE_ROOT/Afdeling-B/Werkmap/checklist-overdracht.txt|Checklist overdracht collega: dev.ps1 init -> dev.ps1 doctor -> dev.ps1 up."
)

LEAF_HASHES="$WORKDIR/leaf_hashes.txt"
: > "$LEAF_HASHES"
leaf_put_count=0
for spec in "${LEAF_FILES[@]}"; do
  rel_path="${spec%%|*}"
  content="${spec#*|}"
  tmp_txt="$WORKDIR/leaf_${leaf_put_count}.txt"
  printf "%s\nTimestamp: %s\n" "$content" "$(date -u +%FT%TZ)" > "$tmp_txt"
  f_sha="$(sha256sum "$tmp_txt" | awk '{print $1}')"
  enc="$(url_encode_path "$rel_path")"
  code="$(curl -K "$CURL_CFG" -X PUT --data-binary "@$tmp_txt" -H "Content-Type: text/plain; charset=utf-8" -o /dev/null -w '%{http_code}' "$BASE_URL/$enc")"
  assert_status "$code" "201" "PUT /$rel_path"
  printf "%s|%s\n" "$rel_path" "$f_sha" >> "$LEAF_HASHES"
  leaf_put_count=$((leaf_put_count + 1))
done
pass "Uploaded $leaf_put_count demo .txt files across 4 leaf folders (incl. UTF-8 spaces/accents)"

# Verify PROPFIND Depth: 1 on every leaf folder (trailing '/' on collection href, exact file count, no desktop.ini)
LEAF_DIRS=(
  "$TREE_ROOT/Afdeling-A/Project-2026/01-Intake|3"
  "$TREE_ROOT/Afdeling-A/Project-2026/02-Beoordeling|2"
  "$TREE_ROOT/Afdeling-B/Archief/2025|2"
  "$TREE_ROOT/Afdeling-B/Werkmap|2"
)
for lspec in "${LEAF_DIRS[@]}"; do
  ldir="${lspec%%|*}"
  expected_files="${lspec#*|}"
  enc="$(url_encode_path "$ldir")"
  pf_leaf="$WORKDIR/pf_leaf.xml"
  code="$(curl -K "$CURL_CFG" -X PROPFIND -H "Depth: 1" -o "$pf_leaf" -w '%{http_code}' "$BASE_URL/$enc")"
  assert_status "$code" "207" "PROPFIND /$ldir"
  resp_cnt="$(grep -o '<D:response>' "$pf_leaf" | wc -l | tr -d ' ')"
  expected_resp=$((expected_files + 1))
  [[ "$resp_cnt" -eq "$expected_resp" ]] || fail "PROPFIND /$ldir expected $expected_resp responses, got $resp_cnt"
  grep -q "/</D:href>" "$pf_leaf" || fail "PROPFIND /$ldir missing trailing '/' on collection href (davfs2 quirk)"
done

# Read back every demo .txt leaf file and verify exact SHA-256
verified_leaves=0
while IFS='|' read -r rel_path expected_sha; do
  enc="$(url_encode_path "$rel_path")"
  dl_leaf="$WORKDIR/dl_leaf.txt"
  code="$(curl -K "$CURL_CFG" -o "$dl_leaf" -w '%{http_code}' "$BASE_URL/$enc")"
  assert_status "$code" "200" "GET /$rel_path"
  actual_sha="$(sha256sum "$dl_leaf" | awk '{print $1}')"
  [[ "$actual_sha" == "$expected_sha" ]] || fail "SHA-256 mismatch on /$rel_path ($actual_sha != $expected_sha)"
  verified_leaves=$((verified_leaves + 1))
done < "$LEAF_HASHES"
TREE_END_MS="$(now_ms)"
TREE_WALL_MS=$((TREE_END_MS - TREE_START_MS))
pass "PROPFIND walked all 4 leaf folders & verified SHA-256 of all $verified_leaves demo .txt files in ${TREE_WALL_MS} ms"

# ------------------------------------------------------------------------------
# T6 & T7: 55 MiB Chunked Upload Benchmark (5 MiB chunks) + Integrity Download
# ------------------------------------------------------------------------------
MKCOL_STAGE_MS=0
CHUNKS_WALL_MS=0
CHUNK_COUNT=0
PROPFIND_STAGE_MS=0
MOVE_COMMIT_MS=0
GET_LARGE_MS=0
RANGE_MS=0
PAYLOAD_BYTES=0

if [[ "$SKIP_LARGE" -eq 0 ]]; then
  echo ""
  echo "[T6] Chunked Upload Benchmark: ${SIZE_MB} MiB in ${CHUNK_MB} MiB chunks (parallel=$PARALLEL)"
  payload_file="$WORKDIR/payload-${SIZE_MB}mb.bin"
  t0="$(now_ms)"
  dd if=/dev/urandom of="$payload_file" bs=1048576 count="$SIZE_MB" 2>/dev/null
  PAYLOAD_BYTES="$(wc -c < "$payload_file" | tr -d ' ')"
  PAYLOAD_SHA="$(sha256sum "$payload_file" | awk '{print $1}')"
  t1="$(now_ms)"
  printf "  [INFO] Generated %s bytes random payload in %d ms (SHA-256: %s)\n" "$PAYLOAD_BYTES" "$((t1 - t0))" "$PAYLOAD_SHA"

  tx_id="linux-$(date +%s)-$$"
  tx_url="$BASE_URL/dav/uploads/$USER_ID/$tx_id"

  t0="$(now_ms)"
  code="$(curl -K "$CURL_CFG" -X MKCOL \
    -H "OC-Total-Length: $PAYLOAD_BYTES" \
    -H "OC-Checksum: SHA256:$PAYLOAD_SHA" \
    -H "X-Upload-Content-Type: application/octet-stream" \
    -o /dev/null -w '%{http_code}' "$tx_url")"
  t1="$(now_ms)"
  MKCOL_STAGE_MS=$((t1 - t0))
  assert_status "$code" "201" "MKCOL $tx_url"
  pass "MKCOL /dav/uploads/$USER_ID/$tx_id -> 201 in ${MKCOL_STAGE_MS} ms"

  CHUNK_BYTES=$((CHUNK_MB * 1024 * 1024))
  CHUNK_COUNT=$(( (PAYLOAD_BYTES + CHUNK_BYTES - 1) / CHUNK_BYTES ))
  chunks_dir="$WORKDIR/chunks"
  mkdir -p "$chunks_dir"

  chunk_metrics="$WORKDIR/chunk_metrics.log"
  : > "$chunk_metrics"

  upload_one_chunk() {
    local idx="$1"
    local offset_mb="$2"
    local chunk_name
    chunk_name="$(printf '%05d' "$idx")"
    local src_file="$chunks_dir/chunk_${chunk_name}.bin"
    dd if="$payload_file" of="$src_file" bs=1048576 skip="$offset_mb" count="$CHUNK_MB" 2>/dev/null
    local c_bytes
    c_bytes="$(wc -c < "$src_file" | tr -d ' ')"
    local hdr_out="$WORKDIR/chunk_${chunk_name}.hdr"
    local c_t0 c_t1 c_ms c_code c_tier c_mbps
    c_t0="$(now_ms)"
    c_code="$(curl -K "$CURL_CFG" -X PUT \
      --upload-file "$src_file" \
      -H "Expect:" \
      -H "Content-Type: application/octet-stream" \
      -D "$hdr_out" -o /dev/null -w '%{http_code}' "$tx_url/$chunk_name")"
    c_t1="$(now_ms)"
    c_ms=$((c_t1 - c_t0))
    c_tier="$(get_header "$hdr_out" "X-RateLimit-Tier")"
    c_mbps="$(calc_mbps "$c_bytes" "$c_ms")"
    printf "%s %s %s %s %s %s\n" "$chunk_name" "$c_code" "$c_bytes" "$c_ms" "$c_mbps" "${c_tier:-none}" >> "$chunk_metrics"
    rm -f "$src_file"
    if [[ "$c_code" != "201" && "$c_code" != "204" ]]; then
      echo "ERROR: chunk $chunk_name returned HTTP $c_code" >&2
      return 1
    fi
  }

  CHUNKS_START_MS="$(now_ms)"
  active_pids=()
  for (( idx = 1; idx <= CHUNK_COUNT; idx++ )); do
    offset_mb=$(( (idx - 1) * CHUNK_MB ))
    if (( PARALLEL == 1 )); then
      upload_one_chunk "$idx" "$offset_mb"
    else
      upload_one_chunk "$idx" "$offset_mb" &
      active_pids+=("$!")
      if (( ${#active_pids[@]} >= PARALLEL )); then
        wait "${active_pids[0]}"
        active_pids=("${active_pids[@]:1}")
      fi
    fi
  done
  for pid in "${active_pids[@]+"${active_pids[@]}"}"; do
    wait "$pid"
  done
  CHUNKS_END_MS="$(now_ms)"
  CHUNKS_WALL_MS=$((CHUNKS_END_MS - CHUNKS_START_MS))

  sort "$chunk_metrics" | while read -r cname ccode cbytes cms cmbps ctier; do
    printf "    chunk %s: HTTP %s | %s bytes | %4d ms | %6s MiB/s | tier=%s\n" \
      "$cname" "$ccode" "$cbytes" "$cms" "$cmbps" "$ctier"
  done
  pass "Uploaded $CHUNK_COUNT chunks ($PAYLOAD_BYTES bytes) in ${CHUNKS_WALL_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$CHUNKS_WALL_MS") MiB/s)"

  t0="$(now_ms)"
  pf_stage="$WORKDIR/t6-stage.xml"
  code="$(curl -K "$CURL_CFG" -X PROPFIND -H "Depth: 1" -o "$pf_stage" -w '%{http_code}' "$tx_url")"
  t1="$(now_ms)"
  PROPFIND_STAGE_MS=$((t1 - t0))
  assert_status "$code" "207" "PROPFIND $tx_url"
  staged_responses="$(grep -o '<D:response>' "$pf_stage" | wc -l | tr -d ' ')"
  expected_responses=$((CHUNK_COUNT + 1))
  [[ "$staged_responses" -eq "$expected_responses" ]] || fail "PROPFIND staging expected $expected_responses entries, got $staged_responses"
  pass "PROPFIND staging transfer -> 207 in ${PROPFIND_STAGE_MS} ms ($CHUNK_COUNT chunks verified)"

  remote_name="payload-${SIZE_MB}mb.bin"
  if [[ "$DEST_STYLE" == "nextcloud" ]]; then
    dest_url="$BASE_URL/dav/files/$USER_ID/$FOLDER_NAME/$remote_name"
  else
    dest_url="$BASE_URL/$FOLDER_NAME/$remote_name"
  fi
  move_hdr="$WORKDIR/t6-move.hdr"
  move_body="$WORKDIR/t6-move.body"
  t0="$(now_ms)"
  code="$(curl -K "$CURL_CFG" -X MOVE \
    -H "Destination: $dest_url" \
    -H "Overwrite: T" \
    -D "$move_hdr" -o "$move_body" -w '%{http_code}' "$tx_url/.file")"
  t1="$(now_ms)"
  MOVE_COMMIT_MS=$((t1 - t0))
  if [[ "$code" != "201" && "$code" != "204" ]]; then
    cat "$move_body" >&2
    fail "MOVE /.file -> expected 201/204, got $code"
  fi
  oc_fileid="$(get_header "$move_hdr" "OC-FileId")"
  hdr_chunks="$(get_header "$move_hdr" "X-ECM-Upload-Chunks")"
  hdr_bytes="$(get_header "$move_hdr" "X-ECM-Upload-Bytes")"
  [[ "$hdr_chunks" == "$CHUNK_COUNT" ]] || fail "X-ECM-Upload-Chunks mismatch ($hdr_chunks != $CHUNK_COUNT)"
  [[ "$hdr_bytes" == "$PAYLOAD_BYTES" ]] || fail "X-ECM-Upload-Bytes mismatch ($hdr_bytes != $PAYLOAD_BYTES)"
  pass "MOVE /.file commit -> $code in ${MOVE_COMMIT_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$MOVE_COMMIT_MS") MiB/s, OC-FileId=$oc_fileid)"

  code="$(curl -K "$CURL_CFG" -X PROPFIND -H "Depth: 1" -o /dev/null -w '%{http_code}' "$tx_url")"
  assert_status "$code" "404" "Staging transfer deleted after commit"
  pass "Staging folder cleaned up (PROPFIND -> 404)"

  # ----------------------------------------------------------------------------
  # T7: Full 55 MiB Download SHA-256 Check + 1 MiB Range Request (206)
  # ----------------------------------------------------------------------------
  echo ""
  echo "[T7] Download integrity (${SIZE_MB} MiB SHA-256) + HTTP Range (206 Partial Content)"
  dl_large="$WORKDIR/downloaded-${SIZE_MB}mb.bin"
  t0="$(now_ms)"
  code="$(curl -K "$CURL_CFG" -o "$dl_large" -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/$remote_name")"
  t1="$(now_ms)"
  GET_LARGE_MS=$((t1 - t0))
  assert_status "$code" "200" "GET $remote_name"
  dl_bytes="$(wc -c < "$dl_large" | tr -d ' ')"
  dl_sha="$(sha256sum "$dl_large" | awk '{print $1}')"
  [[ "$dl_bytes" == "$PAYLOAD_BYTES" ]] || fail "Downloaded byte count mismatch ($dl_bytes != $PAYLOAD_BYTES)"
  [[ "$dl_sha" == "$PAYLOAD_SHA" ]] || fail "Downloaded SHA-256 mismatch ($dl_sha != $PAYLOAD_SHA)"
  pass "GET $remote_name -> 200 in ${GET_LARGE_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$GET_LARGE_MS") MiB/s, SHA-256 exact match)"

  range_out="$WORKDIR/range-1mb.bin"
  t0="$(now_ms)"
  code="$(curl -K "$CURL_CFG" -H "Range: bytes=0-1048575" -o "$range_out" -w '%{http_code}' "$BASE_URL/$FOLDER_NAME/$remote_name")"
  t1="$(now_ms)"
  RANGE_MS=$((t1 - t0))
  assert_status "$code" "206" "Range GET $remote_name"
  range_bytes="$(wc -c < "$range_out" | tr -d ' ')"
  [[ "$range_bytes" == "1048576" ]] || fail "Range byte count mismatch ($range_bytes != 1048576)"
  pass "Range GET bytes=0-1048575 -> 206 in ${RANGE_MS} ms (1,048,576 bytes)"
fi

# ------------------------------------------------------------------------------
# T8: Cleanup
# ------------------------------------------------------------------------------
echo ""
if [[ "$KEEP_REMOTE" -eq 0 ]]; then
  echo "[T8] Cleanup remote folder /$FOLDER_NAME"
  t0="$(now_ms)"
  code="$(curl -K "$CURL_CFG" -X DELETE -o /dev/null -w '%{http_code}' "$BASE_URL/$FOLDER_NAME")"
  t1="$(now_ms)"
  assert_status "$code" "204" "DELETE /$FOLDER_NAME"
  pass "DELETE /$FOLDER_NAME -> 204 in $((t1 - t0)) ms"
else
  echo "[T8] Skipping remote cleanup (--keep specified): /$FOLDER_NAME retained"
fi

SUITE_END_MS="$(now_ms)"
TOTAL_MS=$((SUITE_END_MS - SUITE_START_MS))

echo ""
echo "========================================================================"
echo "Performance & Verification Summary"
echo "  Checks Passed       : $PASS_COUNT (Failed: $FAIL_COUNT)"
echo "  Total Wall Time     : ${TOTAL_MS} ms"
echo "  Dummy Folder Tree   : ${#TREE_DIRS[@]} folders + ${verified_leaves} demo .txt files in ${TREE_WALL_MS} ms"
if [[ "$SKIP_LARGE" -eq 0 ]]; then
  total_upload_ms=$((MKCOL_STAGE_MS + CHUNKS_WALL_MS + MOVE_COMMIT_MS))
  echo "  Payload             : ${SIZE_MB} MiB (${PAYLOAD_BYTES} bytes) in ${CHUNK_COUNT} x ${CHUNK_MB} MiB chunks"
  echo "  Staging MKCOL       : ${MKCOL_STAGE_MS} ms"
  echo "  Chunk PUTs Total    : ${CHUNKS_WALL_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$CHUNKS_WALL_MS") MiB/s)"
  echo "  Staging PROPFIND    : ${PROPFIND_STAGE_MS} ms"
  echo "  MOVE /.file Commit  : ${MOVE_COMMIT_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$MOVE_COMMIT_MS") MiB/s)"
  echo "  End-to-End Upload   : ${total_upload_ms} ms ($(calc_mbps "$PAYLOAD_BYTES" "$total_upload_ms") MiB/s)"
  echo "  Full Download (GET) : ${GET_LARGE_MS} ms ($(calc_mbps "$PAYLOAD_BYTES" "$GET_LARGE_MS") MiB/s)"
  echo "  Range 1 MiB (206)   : ${RANGE_MS} ms"
fi
echo "========================================================================"
