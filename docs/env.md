# Переменные окружения

[Внешние коннекторы](connectors.md) используют `AGENT_RUNTIME_CONNECTOR_KEY` (открытый ключ каталога, пустое значение отключает обнаружение), `AGENT_RUNTIME_CONNECTOR_WRITES` (по умолчанию `false`), `CONNECTOR_BROWSER_ORIGINS` (JSON с разрешёнными HTTPS-источниками по провайдерам). Compose задаёт `AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors` и `CONNECTOR_KIND` отдельно для каждого сервиса.

Настоящий документ перечисляет переменные из `.env.example`. Файл `.env` в git не входит. На VDS его создаёт выпуск в каталоге на LUKS. Локально его создают копированием примера и `scripts/setup_vds_security_env.py`.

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
| `GOOGLE_APPLICATION_CREDENTIALS` | Путь к JSON-ключу сервисного аккаунта GCP. Compose задаёт его как `/app/data/gcp-service-account.json` для `agent-runtime`, `admin-server` и `vector-worker` |

Вызовы моделей идут напрямую в Vertex AI через LiteLLM и Google Application Default Credentials (ADC).

### Настройки поиска по базе знаний

| Переменная | Где задаётся и для чего |
| --- | --- |
| `RAG_CLIENT_CERT_SHA256` | На админ-сервере. SHA-256-отпечаток DER клиентского сертификата `rag_runtime.crt` (64 hex). При пустом значении `admin-server` читает `/certs/rag_runtime.sha256`, а `setup_vds_security_env.py` и `deploy_vds_prod.py` синхронизируют значение автоматически |
| `AGENT_RUNTIME_RAG_PROVIDER` | В окружении CLI/контейнера. Выбор провайдера поиска (`disabled` или `none` отключает поиск независимо от путей и URL; `http`, `http_mtls` или `admin` требуют все пять `AGENT_RUNTIME_RAG_*`; пустое значение сохраняет автовыбор по комплекту; иное значение отклоняется) |
| `AGENT_RUNTIME_RAG_URL` | В окружении CLI/контейнера. HTTPS-адрес Caddy без пути, по умолчанию в Compose и примере `https://admin-server.internal` |
| `AGENT_RUNTIME_RAG_CA` | В окружении CLI/контейнера. Путь к PEM Root CA (`/app/certs/ca.crt`) для TLS Caddy (`caddy_internal.crt`) и проверки сертификата подписи админ-сервера |
| `AGENT_RUNTIME_RAG_CLIENT_CERT` | В окружении CLI/контейнера. Путь к PEM-файлу выделенного клиентского сертификата рантайма (`/app/certs/rag_runtime.crt`) |
| `AGENT_RUNTIME_RAG_CLIENT_KEY` | В окружении CLI/контейнера. Путь к PEM-файлу закрытого ключа этого сертификата (`/app/certs/rag_runtime.key`) |
| `AGENT_RUNTIME_RAG_SERVER_CERT` | В окружении CLI/контейнера. Путь к доверенному PEM-сертификату ключа подписи админ-сервера (`/app/certs/admin_server.crt`) |

CLI читает настройки из окружения процесса. Для подключения поиска задай все пять `AGENT_RUNTIME_RAG_*`. Клиентский сертификат должен быть выдан Root CA платформы для клиентской аутентификации (`CN=agent-runtime-rag`, `OU=Financial AI RAG Reader`). Его закрытый ключ изолируется в томе `agent_runtime_certs` без чужих ключей. Внутренний серверный TLS-сертификат Caddy (`caddy_internal.crt`) также подписан Root CA платформы, поэтому одного `/app/certs/ca.crt` достаточно и для TLS-соединения с `admin-server.internal`, и для проверки подписи квитанций. Админ-сервер проверяет отпечаток на маршрутах поиска и чтения источников.

### Подключение финансовых инструментов

Для каждого домена `BANK`, `INVEST`, `DIGITAL` параметр `AGENT_RUNTIME_<DOMAIN>_PROVIDER` принимает `disabled` или `none` для отключения. Значения `simulation`, `http` и `http_mtls` выбирают учебный HTTP-клиент с проверкой TLS. Пустое значение сохраняет выбор по комплекту параметров. При отсутствии всего комплекта подключение не создаётся. В `.env.example` приведён заполненный учебный пример.

`AGENT_RUNTIME_<DOMAIN>_READ_ONLY=true` ограничивает доступ чтением. `AGENT_RUNTIME_INVEST_PAPER_ENABLED` управляет учебным торговым адаптером. Для автономного режима задай `false`. Параметр `AGENT_RUNTIME_RAG_PROVIDER=disabled` отключает отдельный источник знаний. Скрипт `scripts/setup_vds_security_env.py` заполняет пустые значения учебных подключений `AGENT_RUNTIME_*` по умолчанию (`URL`, `CA`, `CLIENT_CERT`, `CLIENT_KEY`, `SERVER_CERT`, `STATE_DB`), но сохраняет явные `disabled` и `READ_ONLY` (а также флаг `AGENT_RUNTIME_INVEST_PAPER_ENABLED` и пустые значения этих переключателей). См. [конфигурацию и матрицу контрактов](tools.md).

### Настройки банковской ветки и состояния

| Переменная | Где задаётся и для чего |
| --- | --- |
| `AGENT_RUNTIME_BANK_PROVIDER` | В окружении CLI/контейнера. Режим банковского провайдера (`disabled` или `none` отключает подключение независимо от путей и URL; `simulation`, `http` или `http_mtls` требуют все пять `AGENT_RUNTIME_BANK_*`; пустое значение сохраняет выбор по комплекту) |
| `AGENT_RUNTIME_BANK_READ_ONLY` | В окружении CLI/контейнера. При `true` (`1`, `yes`, `on`) ограничивает банковское подключение режимом только чтения; `false` (`0`, `no`, `off`) или пустое значение сохраняют права адаптера |
| `AGENT_RUNTIME_BANK_URL` | В окружении CLI/контейнера. HTTPS-адрес Caddy, в `.env.example` задан `https://simulation-api.internal` |
| `AGENT_RUNTIME_BANK_CA` | В окружении CLI/контейнера. Путь к PEM Root CA (`/app/certs/ca.crt`) для TLS Caddy и проверки сертификата подписи банка |
| `AGENT_RUNTIME_BANK_CLIENT_CERT` | В окружении CLI/контейнера. Путь к PEM-файлу клиентского сертификата (`/app/certs/runtime_sim.crt`) с `OU=AI Autonomous Financial Agent` (также допустимы `bank_operator`, `bank_service`) |
| `AGENT_RUNTIME_BANK_CLIENT_KEY` | В окружении CLI/контейнера. Путь к PEM-файлу закрытого RSA-ключа (`/app/certs/runtime_sim.key`) |
| `AGENT_RUNTIME_BANK_SERVER_CERT` | В окружении CLI/контейнера. Путь к доверенному PEM-сертификату банка (`/app/certs/bank.crt`) для проверки подписанных квитанций |
| `AGENT_RUNTIME_CLIENT_ID` | В окружении CLI и `execution.py`. Необязательный владелец контекста инструментов по умолчанию: `resolve_owner_client_id` в `adapters/wiring.py` и `execution.py` подставляет его в `ConnectionRegistry` при отсутствии явного аргумента `client_id` (включая проверку конфигурации при старте и CLI без `--client-id`, иначе используется `default-client`); для подписанных HTTP-запросов [внутреннего API](runtime-api.md) клиент передаётся из JWT `sub` |
| `AGENT_RUNTIME_ISSUER_KEY` | Публичный ключ Ed25519 пользовательского сервера (Base64 от 32 байт). При пустом значении [API рантайма](runtime-api.md) закрыт, CLI доступен |
| `AGENT_RUNTIME_SOCKET` | Unix-сокет внутреннего HTTP. В Compose задан путь `/app/run/runtime.sock` |
| `AGENT_RUNTIME_JOBS_KEY_FILE` | Файл ключа очереди. В Compose задан путь `/app/jobs-key/jobs.key` в отдельном постоянном томе |
| `AGENT_RUNTIME_PRIVACY_KEY_FILE` | Файл ключа шифрования ПДн и состояний рантайма. В `docker-compose.yml` задан `/app/jobs-key/privacy.key` в томе `agent_runtime_jobs_key`; если переменная не задана, для файловой SQLite БД используется `<db_path>.privacy.key`, а для `:memory:` — эфемерный ключ в оперативной памяти (без записи на диск). При пустом значении переменной, отсутствии файла ключа для уже инициализированной БД, несовпадении с таблицей `privacy_keys` либо нарушении прав (`0o600`, запрет симлинков/`O_NOFOLLOW`) запуск блокируется (fail-closed) |
| `AGENT_RUNTIME_STATE_DB` | В окружении CLI/контейнера. Путь к локальному файлу SQLite (`/app/var/agent_runtime.db` в томе `agent_runtime_data`) для чекпоинтов Supervisor, защищённых таблиц ПДн и привязок (`privacy_keys`, `privacy_mappings`, `privacy_draft_bindings`), журналов банка, инвестиций и цифрового рубля, учебных стратегий и поручений, активированных смарт-контрактов и снимков аналитики. Файл обязателен для черновиков и для `--confirm` и `--reject` |

Для подключения банковской ветки задай полный комплект из пяти `AGENT_RUNTIME_BANK_*` (доверенный CA в `AGENT_RUNTIME_BANK_CA` обязателен). Если не задана ни одна из пяти переменных либо задано `AGENT_RUNTIME_BANK_PROVIDER=disabled` (`none`), банковский подграф остаётся выключенным (`branch_unavailable`); неполный комплект отклоняется при запуске. В Compose Caddy обслуживает `simulation-api.internal` сертификатом `caddy_internal.crt`, выданным Root CA платформы, поэтому для TLS и проверки квитанций достаточно `/app/certs/ca.crt`. Клиент не передаёт `X-Proxy-Secret`: его добавляет Caddy после проверки клиентского TLS-сертификата. При создании файловой БД в `AGENT_RUNTIME_STATE_DB` рантайм ограничивает права выделенного каталога до `0o700` и файла БД (включая `-wal`/`-shm`) до `0o600` на POSIX.

### Настройки инвестиционной ветки

| Переменная | Где задаётся и для чего |
| --- | --- |
| `AGENT_RUNTIME_INVEST_PROVIDER` | В окружении CLI/контейнера. Режим инвестиционного провайдера (`disabled` или `none` отключает HTTP-клиент независимо от путей и URL; `simulation`, `http` или `http_mtls` требуют все пять `AGENT_RUNTIME_INVEST_*`; пустое значение сохраняет выбор по комплекту) |
| `AGENT_RUNTIME_INVEST_READ_ONLY` | В окружении CLI/контейнера. При `true` (`1`, `yes`, `on`) ограничивает инвестиционные подключения (включая paper-адаптер) режимом только чтения; `false` (`0`, `no`, `off`) или пустое значение сохраняют права адаптера |
| `AGENT_RUNTIME_INVEST_PAPER_ENABLED` | В окружении CLI/контейнера. Управляет учебным торговым адаптером `PaperTradingAdapter`: при подключённом инвестиционном сервисе пустое значение или `true` включает торговлю, а `false` отключает её; без внешнего сервиса торговлю включает только явное `true` (пустое значение или `false` оставляют адаптер выключенным) |
| `AGENT_RUNTIME_INVEST_URL` | В окружении CLI/контейнера. HTTPS origin Caddy для локальной симуляции, в `.env.example` задан `https://simulation-api.internal` |
| `AGENT_RUNTIME_INVEST_CA` | Путь к PEM Root CA (`/app/certs/ca.crt`) для проверки TLS Caddy (`caddy_internal.crt`) и сертификата подписи квитанций |
| `AGENT_RUNTIME_INVEST_CLIENT_CERT` | Путь к клиентскому PEM-сертификату (`/app/certs/runtime_sim.crt`) с `OU=AI Autonomous Financial Agent` (или `invest_operator`, `bank_operator`) |
| `AGENT_RUNTIME_INVEST_CLIENT_KEY` | Путь к закрытому RSA-ключу клиентского сертификата (`/app/certs/runtime_sim.key`) |
| `AGENT_RUNTIME_INVEST_SERVER_CERT` | Путь к доверенному PEM-сертификату подписи шлюза симуляции (`/app/certs/bank.crt`) |

Задай либо все пять переменных, либо оставь их пустыми (или укажи `AGENT_RUNTIME_INVEST_PROVIDER=disabled` и `AGENT_RUNTIME_INVEST_PAPER_ENABLED=false`) для выключения ветки. Рантайм получает клиента из `--client-id` или `AGENT_RUNTIME_CLIENT_ID`. Для изменений и повторной сверки используй тот же файл `AGENT_RUNTIME_STATE_DB`. Учебный торговый адаптер хранит поручения там же. [Запуск инвестиционной ветки](runtime.md#локальный-запуск-supervisor)

### Настройки ветки цифрового рубля

| Переменная | Где задаётся и для чего |
| --- | --- |
| `AGENT_RUNTIME_DIGITAL_PROVIDER` | В окружении CLI/контейнера. Режим провайдера цифрового рубля (`disabled` или `none` отключает подключение независимо от путей и URL; `simulation`, `http` или `http_mtls` требуют все пять `AGENT_RUNTIME_DIGITAL_*`; пустое значение сохраняет выбор по комплекту) |
| `AGENT_RUNTIME_DIGITAL_READ_ONLY` | В окружении CLI/контейнера. При `true` (`1`, `yes`, `on`) ограничивает подключение цифрового рубля режимом только чтения; `false` (`0`, `no`, `off`) или пустое значение сохраняют права адаптера |
| `AGENT_RUNTIME_DIGITAL_URL` | В окружении CLI/контейнера. HTTPS origin Caddy для шлюза симуляции, в `.env.example` задан `https://simulation-api.internal` |
| `AGENT_RUNTIME_DIGITAL_CA` | Путь к PEM Root CA (`/app/certs/ca.crt`) для проверки TLS Caddy (`caddy_internal.crt`) и сертификата подписи квитанций |
| `AGENT_RUNTIME_DIGITAL_CLIENT_CERT` | Путь к клиентскому PEM-сертификату (`/app/certs/runtime_sim.crt`) с `OU=AI Autonomous Financial Agent` (или `digital_operator`, `bank_operator`) |
| `AGENT_RUNTIME_DIGITAL_CLIENT_KEY` | Путь к закрытому RSA-ключу клиентского сертификата (`/app/certs/runtime_sim.key`) |
| `AGENT_RUNTIME_DIGITAL_SERVER_CERT` | Путь к доверенному PEM-сертификату подписи шлюза симуляции (`/app/certs/bank.crt`) |

Задай все пять переменных для включения ветки цифрового рубля либо оставь их пустыми или укажи `AGENT_RUNTIME_DIGITAL_PROVIDER=disabled` для выключения (`branch_unavailable`); неполный комплект отклоняется при запуске. Доверенный владелец берётся из `--client-id` или `AGENT_RUNTIME_CLIENT_ID`, а состояние черновиков, контекста уточнений и контрактов хранится в `AGENT_RUNTIME_STATE_DB`. [Запуск ветки цифрового рубля](runtime.md#локальный-запуск-supervisor)

---

## 2. PostgreSQL и pgAdmin

| Переменная | Назначение |
| --- | --- |
| `POSTGRES_USER` | Пользователь административной базы |
| `POSTGRES_PASSWORD` | Пароль этого пользователя |
| `POSTGRES_DB` | Имя административной базы |
| `POSTGRES_SSLMODE` | Режим TLS. Боевое значение `verify-full` |
| `BANK_DB_PASSWORD` | Пароль роли `bank_app` |
| `INVEST_DB_PASSWORD` | Пароль роли `invest_app` |
| `DIGITAL_DB_PASSWORD` | Пароль роли `digital_app` |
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
| `CADDY_CLIENT_AUTH_MODE` | Режим клиента Caddy. Боевое значение `require_and_verify` |
| `PROXY_INTERNAL_SECRET` | Секрет заголовка `X-Proxy-Secret`. Без него Compose не запускает Caddy, административный сервер и шлюз симуляции |
| `ADMIN_DOMAIN` | Публичное DNS-имя входа. Шаблон для нового VPS задаёт `admin.finance-ai.site`. При пустом значении применяется совместимый резервный адрес `admin.fin-ai-agent.ru`. До 64 символов для `CN`. Управляет сайтом Caddy, `CN` и `SAN` его сертификата, `SAN` сертификата административного API и CORS обоих API |
| `ADMIN_LOCAL_DOMAIN` | Локальное DNS-имя входа. По умолчанию `admin.fin-ai-agent.local`. Входит в конфигурацию Caddy, SAN сертификатов Caddy и административного API, а также в CORS обоих API |
| `CORS_ALLOWED_ORIGINS` | Дополнительные точные origin через запятую для административного API и шлюза симуляций. Разрешены HTTPS, HTTP для loopback и точные origin приложения Tauri. Пути, credentials и wildcard отклоняются |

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
| `REDIS_PASSWORD` | Пароль Redis |
| `REDIS_SSL` | Ходить в Redis по TLS |
| `EMBEDDING_MODEL_NAME` | Модель эмбеддингов Vertex AI. В примере `vertex_ai/gemini-embedding-2` |
| `CHUNK_BATCH_SIZE` | Размер пакета нарезки |
| `CHUNK_SLEEP_SECONDS` | Пауза между пакетами |
| `CHUNK_SIZE` | Длина чанка |
| `CHUNK_OVERLAP` | Перехлёст чанков |
| `CHROMA_AUTH_TOKEN` | Токен ChromaDB |
| `CHROMA_ENVELOPE_ENCRYPTION_ENABLED` | Шифровать чанки до записи в ChromaDB |

---

## 6. Агенты, оракул и распознавание

| Переменная | Назначение |
| --- | --- |
| `AGENT_DIGITAL_BOOTSTRAP_TOKEN` | Токен агента цифрового рубля |
| `AGENT_BANK_BOOTSTRAP_TOKEN` | Токен банковского агента |
| `AGENT_INVEST_BOOTSTRAP_TOKEN` | Токен инвестиционного агента |
| `AGENT_MAIN_BOOTSTRAP_TOKEN` | Токен основного агента |
| `ORACLE_BOOTSTRAP_TOKEN` | Токен финансового оракула |
| `AGENT_ORACLE_BOOTSTRAP_TOKEN` | Токен агента оракула |
| `CONTENTAI_USERNAME` | Пользователь Content AI |
| `CONTENTAI_PASSWORD` | Пароль Content AI |
| `CONTENT_AI_API_URI` | Адрес SOAP-сервиса распознавания |

---

## 7. Строгий режим

| Переменная | Назначение |
| --- | --- |
| `STRICT_SECURITY` | Включённый строгий контур. В Compose для сервера и шлюза задано `true` |
| `REQUIRE_ENCLAVE_SIGNATURE` | Требовать подпись программного контура анклава |
| `REQUIRE_ORACLE_SIGNATURE` | Требовать подпись оракула |
| `ISOLATE_ADMIN_CLIENT_KEY` | Compose задаёт `true` для `root-ca`. Ранее выпущенный клиентский PEM-ключ сохраняется только в `admin_client_certs`. Ключ для регистрации Windows создаётся на рабочей станции. |
