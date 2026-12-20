---
name: service-boundaries
description: Размещение кода и контракты между сервисами Financial-AI-Agent. Применять при новом импорте, переносе модуля или изменении межсервисного интерфейса.
---

# Границы сервисов

Начни с docs/architecture/src.md, контейнерного entrypoint и фактического вызывающего кода. `src/admin/servers`, `src/admin/client`, `src/agent_runtime`, `src/connectors` и `src/pki` не импортируют внутренние модули друг друга. Сохраняй договорённости HTTP, Redis и сертификатных томов. Скрипты PostgreSQL находятся в src/infra/storage/postgres. Роли admin_app и vector_app разделены. Ядро хранит состояние в PostgreSQL (runtime_db, роль runtime_app) через runtime_pg_net.

Общие помощники без знания прикладного домена размещай в src/common. Проверь, что они доступны во всех Docker-образах, которые их импортируют. Секрет или закрытый ключ сервиса не читают из дерева соседнего сервиса.

Маршруты Caddy находятся в src/infra/caddy/Caddyfile. Шлюзы Gemini и Tavily в src/gateways выпускаются отдельно от Compose. При изменении межсервисного контракта проверь клиента, сервер, расположение секретов, тесты и соответствующий раздел документации.
