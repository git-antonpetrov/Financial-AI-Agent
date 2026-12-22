#!/usr/bin/env bash
# Собирает автономный комплект Finance AI Admin.app для macOS arm64.
set -euo pipefail

CONFIGURATION="Release"
PYTHON_BIN="${PYTHON:-python3}"
NO_RESTORE=0
INSTALLER=0

while [[ $# -gt 0 ]]; do
    case "$1" in
        --configuration)
            if [[ $# -lt 2 ]]; then
                echo "Для параметра --configuration требуется значение." >&2
                exit 2
            fi
            CONFIGURATION="$2"
            shift 2
            ;;
        --python)
            if [[ $# -lt 2 ]]; then
                echo "Для параметра --python требуется значение." >&2
                exit 2
            fi
            PYTHON_BIN="$2"
            shift 2
            ;;
        --installer)
            INSTALLER=1
            shift
            ;;
        --no-restore)
            NO_RESTORE=1
            shift
            ;;
        *)
            echo "Неизвестный параметр: $1" >&2
            exit 2
            ;;
    esac
done

if [[ "$CONFIGURATION" != "Release" && "$CONFIGURATION" != "Debug" ]]; then
    echo "Недопустимая конфигурация: $CONFIGURATION (ожидается Release или Debug)." >&2
    exit 2
fi

if [[ "$(uname -s)" != "Darwin" || "$(uname -m)" != "arm64" ]]; then
    echo "Сборка macOS-комплекта требует Darwin arm64 (текущая среда: $(uname -s) $(uname -m))." >&2
    exit 1
fi

command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "Не найден интерпретатор Python: $PYTHON_BIN" >&2; exit 1; }
command -v dotnet >/dev/null 2>&1 || { echo "Не найден инструмент dotnet (.NET 10 SDK)." >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../../.." && pwd)"

STAGE_BASE="$REPO_ROOT/artifacts/client/osx-arm64/$CONFIGURATION"
BACKEND_DIR="$STAGE_BASE/backend"
FRONTEND_DIR="$STAGE_BASE/frontend"
BUNDLE_DIR="$STAGE_BASE/bundle"
APP_DIR="$BUNDLE_DIR/Finance AI Admin.app"

"$PYTHON_BIN" "$SCRIPTS_ROOT/backend/build.py" \
    --rid osx-arm64 \
    --configuration "$CONFIGURATION" \
    --python "$PYTHON_BIN" \
    --output "$BACKEND_DIR"

FRONTEND_ARGS=(
    "$SCRIPTS_ROOT/frontend/build.py"
    --rid osx-arm64
    --configuration "$CONFIGURATION"
    --output "$FRONTEND_DIR"
)
if [[ "$INSTALLER" -eq 1 ]]; then
    FRONTEND_ARGS+=(--single-file)
fi
if [[ "$NO_RESTORE" -eq 1 ]]; then
    FRONTEND_ARGS+=(--no-restore)
fi
"$PYTHON_BIN" "${FRONTEND_ARGS[@]}"

rm -rf "$BUNDLE_DIR"
mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources/backend"

# Копирует опубликованную оболочку Avalonia в Contents/MacOS без служебного manifest.json этапа.
for entry in "$FRONTEND_DIR"/*; do
    base_name="$(basename "$entry")"
    if [[ "$base_name" == "manifest.json" ]]; then
        continue
    fi
    cp -R "$entry" "$APP_DIR/Contents/MacOS/"
done

# Размещает sidecar в Contents/Resources/backend в соответствии с контрактом Sidecar.cs для macOS.
if [[ -d "$BACKEND_DIR/backend" ]]; then
    cp -R "$BACKEND_DIR/backend/." "$APP_DIR/Contents/Resources/backend/"
else
    echo "Не найден собранный каталог sidecar: $BACKEND_DIR/backend" >&2
    exit 1
fi

chmod +x "$APP_DIR/Contents/MacOS/FinancialAdmin"
chmod +x "$APP_DIR/Contents/Resources/backend/admin-backend"

cat >"$APP_DIR/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>ru</string>
    <key>CFBundleDisplayName</key>
    <string>Finance AI Admin</string>
    <key>CFBundleExecutable</key>
    <string>FinancialAdmin</string>
    <key>CFBundleIdentifier</key>
    <string>org.financialai.admin</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleName</key>
    <string>Finance AI Admin</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleShortVersionString</key>
    <string>0.2.0</string>
    <key>CFBundleVersion</key>
    <string>0.2.0</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
EOF

if [[ "$INSTALLER" -eq 1 ]]; then
    codesign --force --deep --sign - "$APP_DIR"
    codesign --verify --strict --deep "$APP_DIR"
fi

"$PYTHON_BIN" "$SCRIPTS_ROOT/shared/packaging.py" verify-and-manifest \
    --root "$BUNDLE_DIR" \
    --manifest "$BUNDLE_DIR/manifest.json" \
    --rid osx-arm64 \
    --configuration "$CONFIGURATION" \
    --stage bundle

echo "Комплект macOS arm64 готов: $APP_DIR"

if [[ "$INSTALLER" -eq 1 ]]; then
    mkdir -p "$STAGE_BASE/installer"
    package_root="$(mktemp -d "$STAGE_BASE/package.XXXXXXXX")"
    trap 'rm -rf "$package_root"' EXIT
    version="$("$PYTHON_BIN" -c 'import json, sys; print(json.load(sys.stdin)["app_version"])' < "$BUNDLE_DIR/manifest.json")"
    package="$STAGE_BASE/installer/FinancialAdmin-arm64.pkg"
    chmod 755 "$package_root"
    ditto "$APP_DIR" "$package_root/Finance AI Admin.app"
    pkgbuild --root "$package_root" --install-location /Applications --identifier org.financialai.admin \
        --version "$version" "$package"
    pkgutil --payload-files "$package" | grep -F 'Finance AI Admin.app/Contents/MacOS/FinancialAdmin'
fi
