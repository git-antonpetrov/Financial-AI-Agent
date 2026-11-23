---
name: local-run
description: Локальный запуск и безопасная проверка Docker Compose Financial-AI-Agent. Применять на машине разработчика с учебными данными.
---

# Локальный запуск

Используй docs/local.md. Разверни конфигурацию из .env.example, если локального .env ещё нет. Для подготовки значений предназначен scripts/setup_vds_security_env.py. Не заменяй существующее окружение ради проверки. Если требуется проверить Compose, используй docker compose config --quiet, чтобы не печатать развёрнутые переменные.

Из корня запусти docker compose up -d --build при необходимости живого стенда. Проверь docker compose ps и журналы конкретного сервиса с учётом правил secrets. Проверка /health выполняется внутри контейнера Caddy. Ключ GCP в data/gcp-service-account.json нужен для обращений к Vertex. Внешние шлюзы и их адреса настраиваются отдельно.

Для наполнения учебных БД используется docker compose --profile seed up simulations-seeder, для диагностического pgAdmin — docker compose --profile tools up -d pgadmin. Для остановки используй docker compose down. Локальный режим использует учебные данные. Скрипты боевого выпуска и удаления томов не являются частью проверки.
