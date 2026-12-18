#!/usr/bin/env bash
# Выпускает клиентский сертификат из одобренного CSR через одноразовый контейнер Root CA.

set -euo pipefail

if [[ "$#" != "1" || ! "$1" =~ ^[[:xdigit:]]{64}$ ]]; then
    printf '%s\n' 'Использование: bash scripts/issue_admin_device_cert.sh SHA256 < device.req > device.cer' >&2
    exit 2
fi

cd "$(dirname "${BASH_SOURCE[0]}")/../.."
exec docker compose run --rm --no-deps -T --entrypoint python root-ca \
    /app/issue_admin_device.py --approved-sha256 "$1"
