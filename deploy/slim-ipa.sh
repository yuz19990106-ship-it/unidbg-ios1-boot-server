#!/usr/bin/env sh
set -eu

usage() {
    cat >&2 <<'EOF'
Usage: sh deploy/slim-ipa.sh <input.ipa> <output-slim.ipa> [--store]

Options:
  --store    Use zip -0 (no compression) for fastest runtime extraction by IpaLoader64.
  -h, --help Show this help message.
EOF
}

INPUT_IPA=""
OUTPUT_IPA=""
ZIP_STORE=0

while [ $# -gt 0 ]; do
    case "$1" in
        --store)
            ZIP_STORE=1
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "Error: unknown option: $1" >&2
            usage
            exit 1
            ;;
        *)
            if [ -z "$INPUT_IPA" ]; then
                INPUT_IPA="$1"
            elif [ -z "$OUTPUT_IPA" ]; then
                OUTPUT_IPA="$1"
            else
                echo "Error: unexpected argument: $1" >&2
                usage
                exit 1
            fi
            ;;
    esac
    shift
done

if [ -z "$INPUT_IPA" ] || [ -z "$OUTPUT_IPA" ]; then
    usage
    exit 1
fi

if [ ! -f "$INPUT_IPA" ] || [ ! -r "$INPUT_IPA" ]; then
    echo "Error: input IPA not found or not readable: $INPUT_IPA" >&2
    exit 1
fi

for cmd in unzip zip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Error: required command not found: $cmd" >&2
        exit 1
    fi
done

resolve_abs_path() {
    _target="$1"
    _dir="$(dirname "$_target")"
    _base="$(basename "$_target")"
    (cd "$_dir" && printf '%s/%s\n' "$(pwd -P)" "$_base")
}

INPUT_ABS="$(resolve_abs_path "$INPUT_IPA")"
OUTPUT_DIR="$(dirname "$OUTPUT_IPA")"
mkdir -p "$OUTPUT_DIR"
OUTPUT_ABS="$(resolve_abs_path "$OUTPUT_IPA")"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/slim-ipa.XXXXXX")"
cleanup() {
    rm -rf "$TMP_DIR"
}
trap cleanup EXIT INT TERM

# 1. Extract Info.plist to discover app bundle and CFBundleExecutable
unzip -q -o "$INPUT_ABS" 'Payload/*.app/Info.plist' -d "$TMP_DIR"

INFO_PLIST=""
for candidate in "$TMP_DIR"/Payload/*.app/Info.plist; do
    if [ -f "$candidate" ]; then
        INFO_PLIST="$candidate"
        break
    fi
done

if [ -z "$INFO_PLIST" ]; then
    echo "Error: Payload/*.app/Info.plist not found in $INPUT_IPA" >&2
    exit 1
fi

APP_DIR="$(dirname "$INFO_PLIST")"
APP_NAME="$(basename "$APP_DIR")"
APP_REL="Payload/$APP_NAME"

# 2. Parse CFBundleExecutable from Info.plist (prefer python3 plistlib for macOS + Linux)
EXEC_NAME=""
if command -v python3 >/dev/null 2>&1; then
    EXEC_NAME="$(python3 - "$INFO_PLIST" <<'PY'
import plistlib
import sys

with open(sys.argv[1], "rb") as f:
    data = plistlib.load(f)
val = data.get("CFBundleExecutable", "")
if isinstance(val, str):
    print(val)
PY
    )"
elif command -v plutil >/dev/null 2>&1; then
    EXEC_NAME="$(plutil -extract CFBundleExecutable raw -o - "$INFO_PLIST" 2>/dev/null || true)"
fi

if [ -n "$EXEC_NAME" ]; then
    EXEC_REL="$APP_REL/$EXEC_NAME"
else
    EXEC_REL="Payload/Grace.app/Grace"
fi

# 3. Extract PkgInfo (optional)
unzip -q -o "$INPUT_ABS" "$APP_REL/PkgInfo" -d "$TMP_DIR" 2>/dev/null || true

# 4. Extract main executable (with fallback to Payload/Grace.app/Grace)
if ! unzip -q -o "$INPUT_ABS" "$EXEC_REL" -d "$TMP_DIR" 2>/dev/null; then
    if [ "$EXEC_REL" != "Payload/Grace.app/Grace" ]; then
        EXEC_REL="Payload/Grace.app/Grace"
        unzip -q -o "$INPUT_ABS" "$EXEC_REL" -d "$TMP_DIR"
    else
        echo "Error: main executable not found in IPA: $EXEC_REL" >&2
        exit 1
    fi
fi

if [ ! -f "$TMP_DIR/$EXEC_REL" ]; then
    echo "Error: failed to extract main executable: $EXEC_REL" >&2
    exit 1
fi

# 5. Extract required frameworks only
for fw in boringssl isecgm LogTransport FlowBasicDynamic; do
    fw_pattern="$APP_REL/Frameworks/${fw}.framework/*"
    if ! unzip -q -o "$INPUT_ABS" "$fw_pattern" -d "$TMP_DIR" 2>/dev/null; then
        echo "Warning: framework not found in IPA: $fw_pattern" >&2
    fi
done

# 6. Repackage slim IPA
OUT_TMP="$TMP_DIR/slim-output.ipa"
if [ "$ZIP_STORE" -eq 1 ]; then
    (cd "$TMP_DIR" && zip -q -r -y -0 "$OUT_TMP" Payload)
    MODE_LABEL="store (-0)"
else
    (cd "$TMP_DIR" && zip -q -r -y "$OUT_TMP" Payload)
    MODE_LABEL="deflate (default)"
fi

mv -f "$OUT_TMP" "$OUTPUT_ABS"

# 7. Print before/after size and entry count summary
format_bytes() {
    awk -v b="$1" 'BEGIN {
        if (b >= 1073741824) printf "%.2f GiB", b / 1073741824;
        else if (b >= 1048576) printf "%.2f MiB", b / 1048576;
        else if (b >= 1024) printf "%.2f KiB", b / 1024;
        else printf "%d B", b;
    }'
}

BEFORE_BYTES="$(wc -c < "$INPUT_ABS" | tr -d ' ')"
AFTER_BYTES="$(wc -c < "$OUTPUT_ABS" | tr -d ' ')"
BEFORE_ENTRIES="$(unzip -Z1 "$INPUT_ABS" | wc -l | tr -d ' ')"
AFTER_ENTRIES="$(unzip -Z1 "$OUTPUT_ABS" | wc -l | tr -d ' ')"
REDUCTION_PCT="$(awk -v a="$BEFORE_BYTES" -v b="$AFTER_BYTES" 'BEGIN {
    if (a > 0) printf "%.2f", (1 - b / a) * 100;
    else printf "0.00";
}')"

cat <<EOF
Slim IPA created: $OUTPUT_IPA
  App bundle:    $APP_REL
  Executable:    $EXEC_REL
  Compression:   $MODE_LABEL
  Before:        $(format_bytes "$BEFORE_BYTES") ($BEFORE_BYTES bytes), $BEFORE_ENTRIES entries
  After:         $(format_bytes "$AFTER_BYTES") ($AFTER_BYTES bytes), $AFTER_ENTRIES entries
  Size reduced:  ${REDUCTION_PCT}%
EOF
