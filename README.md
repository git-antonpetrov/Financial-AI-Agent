# Financial AI Agent

Защищённая модульная платформа финансового ИИ-агента с оркестрацией на LangGraph, контуром защиты персональных данных, базой знаний (RAG), изолированными коннекторами внешних инструментов и настольной рабочей станцией администратора.

## Основные возможности

- **Рантайм агента на LangGraph** — Supervisor маршрутизирует пользовательские запросы по доменным модулям, работает с подписанным внутренним API, очередью задач и восстановлением состояния.
- **Защита ПДн и Zero-Trust периметр** — псевдонимизация персональных данных до обращения к LLM, конвертное шифрование AES-256-GCM при хранении, внутренний Root CA с mTLS между сервисами, асимметричный JWT (RS256), RBAC, обязательная 2FA (TOTP) и единая точка входа через Caddy.
- **RAG и конвейер обработки документов** — извлечение текста, OCR, локальная коррекция, версионированные поколения корпуса знаний и гибридный поиск (PostgreSQL + ChromaDB + MinIO).
- **Изолированные коннекторы без пересборки ядра** — подключение внешних инструментов через отдельные сервисы API, Browser и MCP по криптографически подписанным каталогам Ed25519.
- **Административная рабочая станция (Windows)** — нативное приложение WPF на `.NET 10` с локальным Python sidecar для безопасной обработки документов, управления базой знаний, заявками, пользователями и мониторингом.
- **Автоматизированный CI/CD и выпуск на VPS** — проверки в GitHub Actions (`CI Pipeline`) и выпуск на VPS с разделением подготовки диска, LUKS-тома и запуска контейнеров (`CD Pipeline`).

## Архитектура

```mermaid
flowchart LR
    AdminUI["Admin Client (WPF .NET 10 + Python sidecar)"] -->|HTTPS mTLS| Caddy["Caddy Edge Proxy"]
    Caddy -->|X-Proxy-Secret| AdminAPI["Admin Server (FastAPI)"]

    AdminAPI --> PG[("PostgreSQL (TLS)")]
    AdminAPI --> Redis[("Redis (TLS)")]
    AdminAPI --> MinIO[("MinIO S3 (HTTPS + SSE)")]
    AdminAPI --> Chroma[("ChromaDB (Envelope AES-GCM)")]

    Redis --> DocWorker["Document Worker (OCR / Correction)"]
    Redis --> VecWorker["Vector Worker (Embeddings)"]
    DocWorker --> PG
    DocWorker --> MinIO
    VecWorker --> PG
    VecWorker --> Chroma

    Runtime["Agent Runtime (LangGraph / Gramine Direct)"] -->|mTLS| AdminAPI
    Runtime -->|TLS| Egress["Vertex Egress Gateway"]
    Egress -->|HTTPS| Vertex["Google Vertex AI"]
    Runtime -.->|Signed Catalogs| Connectors["Connectors (API / Browser / MCP)"]
```

- **Публичный доступ** проходит исключительно через `Caddy` (порты `80`/`443`) с проверкой клиентского TLS-сертификата. Базы данных и внутренние API на хост не публикуются.
- **Разделение прав доступа**: сервисы работают под отдельными учётными записями БД, Redis и MinIO, а закрытый ключ подписи запросов и ключ утверждения каталогов инструментов разделены.

## Технологический стек

| Слой | Технологии |
| --- | --- |
| Рантайм и серверная часть | Python 3.11, LangGraph, FastAPI, Pydantic, LiteLLM |
| LLM и эмбеддинги | Google Vertex AI (`gemini-4-neon`, `gemini-4-hydrogen`, `gemini-embedding-2`) |
| Хранилища и очереди | PostgreSQL 15, Redis (TLS), ChromaDB, MinIO (S3 + SSE) |
| Безопасность и сеть | Caddy (mTLS), собственный Root CA (PKI), JWT RS256, TOTP 2FA, AES-256-GCM, Ed25519, Gramine Direct |
| Рабочая станция администратора | C# / WPF (`.NET 10`), локальный Python sidecar, IPC |
| Инфраструктура и проверки | Docker Compose v2, GitHub Actions, Pytest, Ruff, Flake8, Pyright |

## Структура репозитория

| Путь | Назначение |
| --- | --- |
| [`src/agent_runtime`](src/agent_runtime) | Ядро агента (LangGraph Supervisor), модуль `privacy`, состояние, доменные модули, подписанный API и манифест Gramine |
| [`src/admin_server`](src/admin_server) | Административный FastAPI-сервер, аутентификация, RBAC, аудит, индексация и поиск RAG |
| [`src/admin_client`](src/admin_client) | Настольный клиент WPF (`.NET 10`), установщик и локальный Python sidecar |
| [`src/document_processing`](src/document_processing) | Извлечение текста, OCR, локальная коррекция и управление пакетами моделей |
| [`src/connectors`](src/connectors) | Изолированные сервисы коннекторов API, Browser и MCP |
| [`src/pki`](src/pki), [`src/caddy`](src/caddy) | Внутренний Root CA, выпуск и продление сертификатов, конфигурация Caddy |
| [`src/vertex_egress`](src/vertex_egress) | Исходящий TLS-шлюз к Vertex AI |
| [`src/storage/postgres`](src/storage/postgres) | Инициализация PostgreSQL, роли и правила доступа |
| [`src/common`](src/common) | Общие модули (валидация доменов, клиент LLM, работа с секретами и криптографией) |
| [`scripts`](scripts/README.md) | Операционные скрипты выпуска, мониторинга, безопасности, сборки обработчика и миграций |
| [`tests`](tests/README.md) | Автоматические тесты Python, `.NET`, smoke-проверки и бенчмарки |
| [`docs`](docs/README.md) | Подробная техническая документация системы |

Подробная карта исходного кода приведена в [docs/architecture/src.md](docs/architecture/src.md).

## Быстрый локальный запуск

### Требования

- Docker и Docker Compose v2 (для контейнера с Gramine Direct требуется Linux x86-64 с поддержкой seccomp)
- Python 3.11+ (для запуска скриптов настройки и тестов)
- Для вызовов моделей — учётная запись Google Cloud с включённым Vertex AI

### 1. Подготовка окружения

Создай `.env` из шаблона и заполни криптостойкие локальные секреты:

```bash
cp .env.example .env
python scripts/deploy/setup_env.py
```

Скрипт сгенерирует ключи JWT RS256, мастер-ключ `DATA_ENCRYPTION_KEY`, секрет 2FA, пароли сервисов и запишет первичный пароль администратора в `.secrets/initial_admin_password` (оба пути исключены из git).

Для работы с Vertex AI укажи `VERTEX_PROJECT` в `.env` и помести JSON-ключ сервисного аккаунта в `data/gcp-service-account.json`.

### 2. Запуск стека

```bash
docker compose up -d --build
```

Проверка состояния и журналов:

```bash
docker compose ps
docker compose logs -f admin-server caddy
docker compose down
```

### 3. Дополнительные профили Compose

| Профиль | Сервисы | Назначение |
| --- | --- | --- |
| `connectors` | `connector-api`, `connector-browser`, `connector-mcp` | Внешние коннекторы при наличии ключа и подписанных каталогов |
| `web` | `tavily-driver` | Веб-поиск и извлечение страниц через Tavily (`TAVILY_API_KEY`) |
| `tools` | `pgadmin` | Веб-интерфейс администрирования PostgreSQL |

```bash
docker compose --profile tools up -d pgadmin
```

Подробности по локальной среде, пакетам моделей для `document-worker` и проверке ChromaDB см. в [docs/deploy/local.md](docs/deploy/local.md).

## Административное приложение (Windows)

Сборка WPF-клиента на `.NET 10` и запуск нативных тестов:

```powershell
dotnet build src/admin_client/native -c Release
dotnet run --project tests/native -c Release
```

## Тестирование и контроль качества

Основные проверки из корня репозитория:

```bash
# Полный прогон Python-тестов
python -m pytest

# Профильный запуск по разделу
python -m pytest tests/agent_runtime tests/rag

# Статический анализ
ruff check src scripts tests
```

Описание всех разделов тестов, smoke-проверок и бенчмарков см. в [tests/README.md](tests/README.md). Конфигурация CI/CD описана в [.github/workflows/ci.yml](.github/workflows/ci.yml) и [.github/workflows/cd.yml](.github/workflows/cd.yml).

## Развёртывание на VPS

Боевой выпуск разделён на независимые этапы: первичная подготовка хоста, настройка и разблокировка шифрованного LUKS-тома, затем автоматическая доставка через `CD Pipeline` и [scripts/deploy/deploy_prod.py](scripts/deploy/deploy_prod.py).

Полная инструкция по подготовке сервера, хранению секретов и эксплуатации приведена в [docs/deploy/vps.md](docs/deploy/vps.md).

## Текущие границы поставки

- Ядро агента запускается в [Gramine Direct](docs/architecture/gramine.md) на Linux x86-64. Аппаратная изоляция Intel SGX и удалённая аттестация в текущем релизе не подключены; подписи запросов и каталогов проверяются отдельными открытыми ключами Ed25519.
- В поставку не входят банковские симуляторы, реальные банковские драйверы, пользовательский сервер и Wallet — поставщики подключаются отдельно через [коннекторы](docs/architecture/connectors.md).

## Документация

Полное оглавление находится в [docs/README.md](docs/README.md):

- **Архитектура:** [карта `src`](docs/architecture/src.md), [рантайм](docs/architecture/runtime.md), [подписанный API](docs/architecture/runtime-api.md), [Gramine Direct](docs/architecture/gramine.md), [коннекторы](docs/architecture/connectors.md), [финансовые инструменты](docs/architecture/tools.md), [административный API](docs/architecture/admin-api.md), [хранилища](docs/architecture/storage.md)
- **RAG и документы:** [работа с RAG](docs/rag/rag.md), [обработка документов и модели](docs/rag/document-processing.md)
- **Безопасность:** [сеть](docs/security/network.md), [PKI и шифрование](docs/security/pki.md), [защита ПДн и секретов](docs/security/privacy.md)
- **Эксплуатация:** [выпуск на VPS](docs/deploy/vps.md), [локальный запуск](docs/deploy/local.md), [переменные окружения](docs/deploy/env.md), [мониторинг](docs/deploy/monitoring.md)
- **Разработка:** [агентская разработка](docs/development/agents.md), [тесты](tests/README.md), [скрипты](scripts/README.md)

## Лицензия

Проприетарное ПО. Все права защищены — см. [LICENSE](LICENSE).
