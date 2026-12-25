---
name: service-boundaries
description: Размещение кода и контракты между сервисами Financial-AI-Agent. Применять при новом импорте, переносе модуля или изменении межсервисного интерфейса.
---

# Границы сервисов

Начни с docs/architecture/src.md, контейнерного entrypoint и фактического вызывающего кода. `src/admin/servers`, `src/admin/client`, `src/agent_runtime`, `src/connectors` и `src/pki` не импортируют внутренние модули друг друга. Сохраняй договорённости HTTP, Redis и сертификатных томов. Скрипты PostgreSQL находятся в src/infra/storage/postgres. Для app-server и rag-api используй отдельные роли admin_app и rag_api_app. Воркеры используют document_app и vector_app. Ядро хранит состояние в PostgreSQL (runtime_db, роль runtime_app) через runtime_pg_net.

Общие помощники без знания прикладного домена размещай в src/common. Проверь, что они доступны во всех Docker-образах, которые их импортируют. Секрет или закрытый ключ сервиса не читают из дерева соседнего сервиса.

Публичные маршруты к app-server описаны в src/infra/caddy/Caddyfile.app, внутренние к rag-api в src/infra/caddy/Caddyfile.rag. Исходящий TLS-шлюз к Vertex AI находится в src/infra/vertex_egress (основной стек Compose), а драйвер веб-поиска tavily-driver — в src/connectors (профиль web вместе с connectors). При изменении межсервисного контракта проверь клиента, сервер, расположение секретов, тесты и соответствующий раздел документации.
