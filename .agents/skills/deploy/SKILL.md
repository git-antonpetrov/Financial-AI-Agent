---
name: deploy
description: Выпуск Financial-AI-Agent на VDS. Применять при изменении bootstrap, LUKS, deploy_vds_prod, workflow выпуска и docs/deploy.
---

# Выпуск на VDS

Документ процесса — docs/deploy/vds.md. Сверяй его со скриптами host_bootstrap.sh, setup_encrypted_volumes.sh, unlock_volumes.sh, deploy_vds_prod.sh, deploy_vds_prod.py и .github/workflows/deploy.yml.

Подготовка диска — отдельный интерактивный шаг root. Он настраивает LUKS2 aes-xts с ключом 512 бит, переносит Docker data-root на шифрованный том и готовит /opt/financial-ai-agent. После перезагрузки том открывают через unlock_volumes.sh. Парольную фразу не сохраняют. Docker стартует после разблокировки.

Штатный выпуск проверяет, что репозиторий и Docker находятся на одном открытом LUKS-томе, готовит окружение, проверяет режим файла GCP и запускает Compose. Доступность обязательных сервисов и /health проверяется внутри контура. Неготовый healthcheck приводит к ненулевому завершению. GitHub workflow обновляет /opt/financial-ai-agent и запускает выпуск, репозиторный токен хранится на сервере.

Профили connectors и tools и шлюзы Cloudflare запускаются отдельно. Для проверки правки используй синтаксический разбор, тесты оркестратора и сверку документации. Действия на VDS выполняются по отдельному заданию.
