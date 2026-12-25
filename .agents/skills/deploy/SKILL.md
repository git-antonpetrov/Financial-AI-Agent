---
name: deploy
description: Выпуск Financial-AI-Agent на VPS. Применять при изменении bootstrap, LUKS, deploy_prod.sh, deploy_prod.py, workflow выпуска и docs/deploy.
---

# Выпуск на VPS

Документ процесса — docs/deploy/vps.md. Сверяй его со скриптами bootstrap_host.sh, setup_volumes.sh, unlock_volumes.sh, deploy_prod.sh, deploy_prod.py и .github/workflows/cd.yml.

Подготовка диска — отдельный интерактивный шаг root. Он настраивает LUKS2 aes-xts с ключом 512 бит, переносит Docker data-root на шифрованный том и готовит /opt/financial-ai-agent. После перезагрузки том открывают через unlock_volumes.sh. Парольную фразу не сохраняют. Docker стартует после разблокировки.

Штатный выпуск проверяет, что репозиторий и Docker находятся на одном открытом LUKS-томе, готовит окружение, проверяет режим файла GCP и запускает Compose. Доступность обязательных сервисов и /health проверяется внутри контура. Неготовый healthcheck приводит к ненулевому завершению. GitHub workflow обновляет /opt/financial-ai-agent и запускает выпуск, репозиторный токен хранится на сервере.

Профили connectors, web и tools запускаются отдельно. Для проверки правки используй синтаксический разбор, тесты оркестратора и сверку документации. Действия на VPS выполняются по отдельному заданию.
