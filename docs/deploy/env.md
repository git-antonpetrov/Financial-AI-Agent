# Переменные окружения

У рабочей станции собственные параметры. `FAA_WORKSTATION_ROOT` задаёт общий для процессов каталог устройства. По умолчанию мастер клиента Windows x64 скачивает модели с Hugging Face. Для [подписанного каталога](../rag/document-processing.md#подписанный-каталог) задай `FAA_MODELS_SOURCE` и `FAA_MODELS_PUBLIC_KEY` до запуска клиента. Наличие хотя бы одной переменной, даже пустой, отключает прямую загрузку. Чтобы вернуться к ней, удали обе переменные из окружения клиента и перезапусти его. Модели сервера устанавливаются отдельно в подкаталоги `ocr`, `correction` и `poi` внутри `DOCUMENT_MODELS_DIR`. Compose монтирует их в `document-worker` только для чтения.

Для `document-worker` скрипт подготовки окружения создаёт три независимых пароля. `DOCUMENT_DB_PASSWORD` относится к PostgreSQL, `REDIS_DOCUMENT_PASSWORD` — к пользователю очереди, `DOCUMENT_MINIO_PASSWORD` — к учётной записи бакета. При обновлении существующей установки добавь их до проверки Compose. Общий ключ шифрования данных должен совпадать с ключом приёмника.

`DOCUMENT_MODELS_DIR` задаёт путь к моделям на хосте. `DOCUMENT_TIMEOUT_SECONDS` ограничивает каждую попытку на этапе обработки и индексации (1800 секунд), `DOCUMENT_MAX_ATTEMPTS` задаёт число попыток на этап (3). [Лимит файлов](../rag/document-processing.md#серверная-очередь) хранится в PostgreSQL.

[Внешние коннекторы](../architecture/connectors.md) используют `AGENT_RUNTIME_CONNECTOR_KEY` (открытый ключ каталога, пустое значение отключает обнаружение), `AGENT_RUNTIME_CONNECTOR_WRITES` (по умолчанию `false`), `CONNECTOR_BROWSER_ORIGINS` (JSON с разрешёнными HTTPS-источниками по провайдерам). Compose задаёт `AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors` и `CONNECTOR_KIND` отдельно для каждого сервиса.

Настоящий документ перечисляет переменные из `.env.example`. Файл `.env` в git не входит. На VPS его создаёт выпуск в каталоге на LUKS. Локально его создают копированием примера и `scripts/deploy/setup_env.py`.

Скрипт заменяет известные плейсхолдеры и не печатает пароль администратора. Уже случайные значения он не перезаписывает. Плейсхолдеры из примера в боевой `.env` оставлять нельзя: строгий режим их отклоняет.

---

## 1. Модели Google Cloud

| Переменная | Назначение |
| --- | --- |
| `VERTEX_PROJECT` | Проект Google Cloud |
| `VERTEX_LOCATION` | Регион моделей. В примере `global` |
| `MAIN_MODEL_NAME` | Модель Supervisor в Vertex AI. По умолчанию `vertex_ai/gemini-4-neon` |
| `MAIN_REASONING_EFFORT` | Усилие рассуждения основной модели |
| `RAG_DATA_MODEL_NAME` | Модель разбора документов RAG. В примере `vertex_ai/gemini-4-hydrogen` |
| `RAG_DATA_REASONING_EFFORT` | Уровень рассуждения модели RAG. Для Gemini 4 Hydrogen доступны `low`, `medium`, `high` и `xhigh` |
| `GOOGLE_APPLICATION_CREDENTIALS` | Путь к JSON-ключу сервисного аккаунта GCP. Compose задаёт его как `/app/data/gcp-service-account.json` для `agent-runtime`, `app-server`, `rag-api` и `vector-worker` |

Клиенты используют LiteLLM и Google Application Default Credentials (ADC). Для ядра Compose направляет TLS к Google через [vertex-egress](../architecture/gramine.md). При изменении VERTEX_LOCATION пересоздай шлюз и agent-runtime вместе.

### Настройки поиска по базе знаний

| Переменная | Где задаётся и для чего |
| --- | --- |
| `RAG_CLIENT_CERT_SHA256` | В `rag-api`. SHA-256-отпечаток DER клиентского сертификата `rag_runtime.crt` (64 hex). При пустом значении `rag-api` читает `/certs/rag_runtime.sha256`, а `setup_env.py` и `deploy_prod.py` синхронизируют значение автоматически |
| `AGENT_RUNTIME_RAG_PROVIDER` | Управляет служебным каналом отчётов и заявок. `disabled` или `none` отключает канал, `http`, `http_mtls` или `admin` требуют все пять параметров ниже. Пустое значение сохраняет автовыбор по комплекту |
| `TAVILY_API_KEY` | Передай отдельно через окружение Compose для `tavily-driver` при включении профиля `web` вместе с `connectors`. Шаблон и автоматическая подготовка окружения этот ключ не задают |
| `AGENT_RUNTIME_RAG_URL` | В окружении CLI/контейнера. HTTPS-адрес Caddy без пути, по умолчанию в Compose и примере `https://admin-server.internal` |
| `AGENT_RUNTIME_RAG_CA` | В окружении CLI/контейнера. Путь к PEM Root CA (`/app/certs/ca.crt`) для TLS Caddy (`caddy_internal.crt`) и проверки сертификата подписи админ-сервера |
| `AGENT_RUNTIME_RAG_CLIENT_CERT` | В окружении CLI/контейнера. Путь к PEM-файлу выделенного клиентского сертификата рантайма (`/app/certs/rag_runtime.crt`) |
| `AGENT_RUNTIME_RAG_CLIENT_KEY` | В окружении CLI/контейнера. Путь к PEM-файлу закрытого ключа этого сертификата (`/app/certs/rag_runtime.key`) |
| `AGENT_RUNTIME_RAG_SERVER_CERT` | В окружении CLI/контейнера. Путь к доверенному PEM-сертификату ключа подписи админ-сервера (`/app/certs/admin_server.crt`) |

Пользовательский поиск требует профиль `connectors`, ключ `AGENT_RUNTIME_CONNECTOR_KEY` и [подписанный каталог](../architecture/connectors.md). В Compose API читает отпечаток драйвера из `/certs/rag_driver.sha256`. Вне Compose его можно указать в `RAG_DRIVER_CERT_SHA256` или задать путь к файлу через `RAG_DRIVER_CERT_SHA256_FILE`. Ключи служебного канала и драйвера хранятся в [разных томах](../security/pki.md).

### Внутренний API и состояние

| Переменная | Где задаётся и для чего |
| --- | --- |
| `AGENT_RUNTIME_CLIENT_ID` | В окружении CLI и `agents/supervisor/execution.py`. Необязательный владелец запуска по умолчанию: функция `resolve_owner_client_id` в [`agents/supervisor/execution.py`](../../src/agent_runtime/agents/supervisor/execution.py) использует его при отсутствии явного аргумента `client_id` (например, при запуске CLI без `--client-id`; если переменная не задана, применяется `default-client`). Для подписанных HTTP-запросов [внутреннего API](../architecture/runtime-api.md) владелец берётся из JWT `sub` |
| `AGENT_RUNTIME_ISSUER_KEY` | Публичный ключ Ed25519 пользовательского сервера (Base64 от 32 байт). При пустом значении [API рантайма](../architecture/runtime-api.md) закрыт, CLI доступен |
| `AGENT_RUNTIME_SOCKET` | Unix-сокет внутреннего HTTP. В Compose мост использует фиксированный путь `/app/run/runtime.sock` |
| `AGENT_RUNTIME_JOBS_KEY_FILE` | Файл ключа очереди. В Compose задан путь `/app/jobs-key/jobs.key` в отдельном постоянном томе |
| `AGENT_RUNTIME_PRIVACY_KEY_FILE` | Файл ключа шифрования ПДн и состояний рантайма. В `docker-compose.yml` задан `/app/jobs-key/privacy.key` в томе `agent_runtime_jobs_key`. Права файла 0600. Восстанавливай исходный ключ для существующей базы. |
| `AGENT_RUNTIME_DB_HOST`, `AGENT_RUNTIME_DB_PORT`, `AGENT_RUNTIME_DB_NAME`, `AGENT_RUNTIME_DB_USER`, `AGENT_RUNTIME_DB_PASSWORD`, `AGENT_RUNTIME_DB_CA` | Compose задаёт postgres-db:5432, runtime_db, runtime_app, пароль из RUNTIME_DB_PASSWORD и /app/certs/ca.crt для verify-full. |
| `AGENT_RUNTIME_LEGACY_STATE` | Проверка прежнего снимка /legacy-state/agent_runtime.db в томе только для чтения. [Импорт](../architecture/storage.md). |

См. [правила резервного копирования](../architecture/storage.md) и [порядок публикации каталогов](../architecture/connectors.md).
## 2. PostgreSQL и pgAdmin

| Переменная | Назначение |
| --- | --- |
| `POSTGRES_USER` | Владелец кластера для локальной инициализации |
| `POSTGRES_PASSWORD` | Пароль этого пользователя |
| `POSTGRES_DB` | Административная база `admin_db` |
| `POSTGRES_PREVIOUS_DB` | Исходное имя административной БД для переименования (раньше `financial_agent`) |
| `RUNTIME_DB_PASSWORD` | Отдельный пароль роли `runtime_app` базы `runtime_db` |
| `ADMIN_DB_PASSWORD` | Пароль роли `admin_app` административного API |
| `VECTOR_DB_PASSWORD` | Пароль роли `vector_app` индексатора PostgreSQL |
| `POSTGRES_SSLMODE` | Режим TLS. Боевое значение `verify-full` |
| `PGADMIN_DEFAULT_EMAIL` | Логин pgAdmin. Сервис в профиле `tools` |
| `PGADMIN_DEFAULT_PASSWORD` | Пароль pgAdmin |

---

## 3. Вход администратора и JWT

| Переменная | Назначение |
| --- | --- |
| `JWT_PRIVATE_KEY` | Закрытый ключ RS256 в одной строке PEM |
| `JWT_PUBLIC_KEY` | Открытый ключ RS256 |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Срок доступа, в примере 15 минут |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Срок обновления, в примере 7 дней |
| `ADMIN_TOTP_SECRET` | Секрет TOTP в Base32 |
| `REQUIRE_2FA` | Требовать второй фактор |
| `ADMIN_PASSWORD_HASH` | Хэш bcrypt пароля администратора |

Пути `JWT_PRIVATE_KEY_PATH` и `JWT_PUBLIC_KEY_PATH` в примере закомментированы. В Compose административный сервер по умолчанию читает ключ сервиса из тома сертификатов.

---

## 4. Корень PKI и граница

| Переменная | Назначение |
| --- | --- |
| `ROOT_CA_PASSPHRASE` | Парольная фраза закрытого ключа корневого центра |
| `FORCE_REGENERATE` | Перевыпустить сертификаты при следующем запуске `root-ca` |
| `REQUIRE_MTLS` | Требовать клиентский сертификат |
| `ALLOWED_MTLS_SUBJECTS` | Допустимые субъекты через запятую. Пустое значение скрипт заполняет CN выпущенного клиента или `superadmin-workstation` |
| `ALLOWED_MTLS_ISSUERS` | Допустимые издатели через запятую. Если список задан, для продления Windows включи `Financial AI Agent Admin Device Renewal Authority` вместе с корневым издателем платформы. Пустое значение оставляет проверку доверенных CA в Caddy. |
| `CADDY_CLIENT_AUTH_MODE` | Скрипт настройки фиксирует `require_and_verify`. Оба шлюза Compose используют этот режим независимо от значения в `.env` |
| `PROXY_APP_SECRET` | Внутренний секрет между `caddy-app` и `app-server` |
| `PROXY_RAG_SECRET` | Внутренний секрет между `caddy-rag` и `rag-api` |
| `RAG_API_DB_PASSWORD` | Пароль минимальной роли PostgreSQL `rag_api_app` для сервиса `rag-api` |
| `ADMIN_DOMAIN` | Публичное DNS-имя входа. Шаблон для нового VPS задаёт `admin.finance-ai.site`. При пустом значении применяется совместимый резервный адрес `admin.fin-ai-agent.ru`. До 64 символов для `CN`. Управляет сайтом Caddy, `CN` и `SAN` его сертификата, `SAN` сертификата административного API и CORS обоих API |
| `ADMIN_LOCAL_DOMAIN` | Локальное DNS-имя входа. По умолчанию `admin.fin-ai-agent.local`. Входит в конфигурацию Caddy, SAN сертификатов Caddy и административного API, а также в CORS обоих API |
| `CORS_ALLOWED_ORIGINS` | Дополнительные точные origin административного API. Пути, credentials и wildcard отклоняются |

---

## 5. Шифрование и хранилища

| Переменная | Назначение |
| --- | --- |
| `DATA_ENCRYPTION_KEY` | Мастер-ключ AES-256-GCM, 64 шестнадцатеричных символа |
| `MINIO_IMAGE` | Необязательный образ MinIO с зафиксированным digest (`elestio/minio@sha256:...`); по умолчанию `elestio/minio:latest` |
| `MINIO_ACCESS_KEY` | Имя корневого пользователя MinIO |
| `MINIO_SECRET_KEY` | Пароль MinIO |
| `MINIO_SECURE` | Ходить в MinIO по HTTPS |
| `MINIO_SSE_ENABLED` | Включить шифрование объектов |
| `MINIO_SSE_TYPE` | `s3` или `ssec` |
| `MINIO_KMS_SECRET_KEY` | Ключ SSE-S3 в виде `имя:32 байта Base64` |
| `MINIO_SSE_C_KEY` | Необязательный ключ клиента, если тип `ssec` |
| `REDIS_PASSWORD` | Пароль административного подключения Redis |
| `REDIS_RAG_PASSWORD` | Отдельный пароль пользователя Redis `rag_api_app`. Скрипт `setup_env.py` создаёт его при первом запуске и обновлении существующей установки |
| `REDIS_VECTOR_PASSWORD` | Пароль пользователя Redis `vector_app` только для очередей индексации |
| `CHROMA_ENVELOPE_KEY` | Отдельный ключ шифрования чанков при его наличии. Иначе применяется `DATA_ENCRYPTION_KEY`. Используй согласованные значения у API и индексатора |
| `REDIS_SSL` | Ходить в Redis по TLS |
| `EMBEDDING_MODEL_NAME` | Модель эмбеддингов Vertex AI. В примере `vertex_ai/gemini-embedding-2` |
| `CHUNK_BATCH_SIZE` | Размер пакета нарезки |
| `CHUNK_SLEEP_SECONDS` | Пауза между пакетами |
| `CHROMA_AUTH_TOKEN` | Токен ChromaDB |
| `CHROMA_ENVELOPE_ENCRYPTION_ENABLED` | Шифровать чанки до записи в ChromaDB |

---

## 6. Распознавание

Распознавание выполняется на рабочей станции или в серверном обработчике без учётных данных внешнего сервиса. Установка моделей и выбор места обработки описаны в [руководстве по обработке документов](../rag/document-processing.md).

---

## 7. Строгий режим

| Переменная | Назначение |
| --- | --- |
| `STRICT_SECURITY` | Включённый строгий контур. В Compose для административного API задано `true` |
| `ISOLATE_ADMIN_CLIENT_KEY` | Compose задаёт `true` для `root-ca`. Ранее выпущенный клиентский PEM-ключ сохраняется только в `admin_client_certs`. Ключ для регистрации Windows создаётся на рабочей станции. |
