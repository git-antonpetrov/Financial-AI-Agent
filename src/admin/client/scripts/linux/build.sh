#!/usr/bin/env bash
# Собирает автономный комплект Finance AI Admin для Linux x64.
set -euo pipefail

CONFIGURATION="Release"
PYTHON_BIN="${PYTHON:-python3}"
NO_RESTORE=0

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

if [[ "$(uname -s)" != "Linux" || "$(uname -m)" != "x86_64" ]]; then
    echo "Сборка Linux-комплекта требует Linux x86_64 (текущая среда: $(uname -s) $(uname -m))." >&2
    exit 1
fi

command -v "$PYTHON_BIN" >/dev/null 2>&1 || { echo "Не найден интерпретатор Python: $PYTHON_BIN" >&2; exit 1; }
command -v dotnet >/dev/null 2>&1 || { echo "Не найден инструмент dotnet (.NET 10 SDK)." >&2; exit 1; }
command -v ldd >/dev/null 2>&1 || { echo "Не найден инструмент ldd для проверки зависимостей." >&2; exit 1; }

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../../.." && pwd)"

STAGE_BASE="$REPO_ROOT/artifacts/client/linux-x64/$CONFIGURATION"
BACKEND_DIR="$STAGE_BASE/backend"
FRONTEND_DIR="$STAGE_BASE/frontend"
BUNDLE_DIR="$STAGE_BASE/bundle"

"$PYTHON_BIN" "$SCRIPTS_ROOT/backend/build.py" \
    --rid linux-x64 \
    --configuration "$CONFIGURATION" \
    --python "$PYTHON_BIN" \
    --output "$BACKEND_DIR"

FRONTEND_ARGS=(
    "$SCRIPTS_ROOT/frontend/build.py"
    --rid linux-x64
    --configuration "$CONFIGURATION"
    --output "$FRONTEND_DIR"
)
if [[ "$NO_RESTORE" -eq 1 ]]; then
    FRONTEND_ARGS+=(--no-restore)
fi
"$PYTHON_BIN" "${FRONTEND_ARGS[@]}"

rm -rf "$BUNDLE_DIR"
mkdir -p "$BUNDLE_DIR/backend"

# Копирует опубликованную оболочку Avalonia без служебного manifest.json этапа.
for entry in "$FRONTEND_DIR"/*; do
    base_name="$(basename "$entry")"
    if [[ "$base_name" == "manifest.json" ]]; then
        continue
    fi
    cp -R "$entry" "$BUNDLE_DIR/"
done

# Размещает sidecar рядом с оболочкой в каталоге backend/ в соответствии с контрактом Sidecar.cs.
if [[ -d "$BACKEND_DIR/backend" ]]; then
    cp -R "$BACKEND_DIR/backend/." "$BUNDLE_DIR/backend/"
else
    echo "Не найден собранный каталог sidecar: $BACKEND_DIR/backend" >&2
    exit 1
fi

chmod +x "$BUNDLE_DIR/FinancialAdmin"
chmod +x "$BUNDLE_DIR/backend/admin-backend"

cat >"$BUNDLE_DIR/finance-ai-admin.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Version=1.0
Name=Finance AI Admin
Comment=Рабочая станция администратора Financial AI Agent
Exec=./FinancialAdmin
Terminal=false
Categories=Office;Finance;
EOF

# Проверяет отсутствие неразрешённых системных библиотек у исполняемого файла оболочки.
ldd_output="$(ldd "$BUNDLE_DIR/FinancialAdmin")"
if grep -q "not found" <<<"$ldd_output"; then
    echo "Обнаружены неразрешённые динамические зависимости у FinancialAdmin:" >&2
    grep "not found" <<<"$ldd_output" >&2
    exit 1
fi

"$PYTHON_BIN" "$SCRIPTS_ROOT/shared/packaging.py" verify-and-manifest \
    --root "$BUNDLE_DIR" \
    --manifest "$BUNDLE_DIR/manifest.json" \
    --rid linux-x64 \
    --configuration "$CONFIGURATION" \
    --stage bundle

echo "Комплект Linux x64 готов: $BUNDLE_DIR"
