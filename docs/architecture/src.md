# Каталог src

Серверная обработка документов начинается в [worker.py](../../src/admin/servers/rag/workers/documents/worker.py). Модули в `src/admin/servers/shared` и `src/admin/servers/rag/workers/shared` координируют [очередь и допуск](../rag/document-processing.md#серверная-очередь). `src/admin/document_processing` проверяет файл, читает цифровой текст и при необходимости выполняет постраничный каскад, `src/admin/servers/rag/workers/vectors` публикует готовые поколения индекса.

| Каталог | Ответственность |
| --- | --- |
| `src/agent_runtime/agents/supervisor` | [Supervisor и CLI](runtime.md#локальный-запуск-supervisor), выбор маршрута (`answer`, `clarify`, `rag`, `external`, `analytics`), согласование, идемпотентность и возобновление операций |
| `src/agent_runtime/agents/knowledge` | [Агент знаний](runtime.md#база-знаний), выбор и проверка источников, поиск по корпусу и в интернете через подписанные каталоги и отчётность через `RagReportingClient` |
| `src/agent_runtime/agents/analytics` | Аналитика (`AnalyticsRuntime`, `AnalyticsStore`): прямое чтение сохранённых снимков из `runtime_db` |
| `src/agent_runtime/agents/digital_ruble` | Контур DSL смарт-контрактов цифрового рубля: автор, каталог шаблонов, компилятор, модели и песочница исполнения (`smart_contracts/`) |
| `src/agent_runtime/api`, `jobs` | [Внутренний API](runtime-api.md), аутентификация, проверка доступности, очередь и изоляция заданий |
| `src/agent_runtime/tools` | [Динамические инструменты рантайма](tools.md): реэкспорт `ExternalGateway` и `DynamicRuntime` из `tools/connectors` (`gateway.py`, `runtime.py`) для обнаружения подписанных каталогов, проверки схем и прав, подтверждений и журнала внешних операций |
| `src/agent_runtime/privacy` | Обезличивание, восстановление разрешённых данных, проверка идентификаторов и [исходящих запросов](../security/privacy.md) |
| `src/agent_runtime/storage` | [Миграции](storage.md) (`001_initial.sql`, `002_domains.sql`), соединения с PostgreSQL, контрольные точки LangGraph, блокировки диалогов и привязка владельцев потоков (`thread_owners.py`, таблица `operations.thread_owners`) |
| `src/agent_runtime/llm`, `shared` | Клиент Vertex AI в `llm`. Общие типы, хелперы маскирования (`shared/models.py`), TLS и адреса локального транспорта в `shared` |
| `src/connectors` | Общий UDS-шлюз и драйверы по типам (`api/`, `mcp/`, `browser/`) — см. [внешние инструменты](connectors.md). Протокол описан в `src/common/wire/connector.py` |
| `src/infra/storage/postgres` | [Инициализация и миграция БД](storage.md), роли, pg_hba и регистрация сервера pgAdmin |
| `src/agent_runtime/enclave` | Манифест и сборка [Gramine Direct](gramine.md), seccomp и мост Unix-сокетов |
| `src/infra/vertex_egress` | Передача TLS к разрешённым узлам Vertex AI и OAuth |
| `src/infra/caddy` | Раздельные шлюзы: публичный mTLS-вход (`Caddyfile.app` → `caddy-app`) и внутренний шлюз RAG (`Caddyfile.rag` → `caddy-rag`) |
| `src/pki` | Выпуск сертификатов и отдельный сервис продления для рабочих станций |
| `src/common` | Код, который подключают несколько сервисов: протоколы обмена (`wire/`), безопасность и валидация (`security/` — затирание памяти, CRL, проверка доменов и секретов), хранилища (`storage/` — TLS для asyncpg и клиент Redis), журналирование (`logging/` — консольный журнал и безопасные технические детали `log_details.py`) и клиент LLM (`llm/`) |
| `src/admin/servers/app` | Административный API (`app-server`): вход, JWT, TOTP, RBAC, журнал аудита, управление документами и мониторинг |
| `src/admin/servers/shared` | Общие доменные модули: работа с документами в `documents/` (`registry.py`, `store.py`, `uploads.py`, `pdf_publication.py`, `minio_client.py`), правовая применимость, общие DB-модели и транспортная безопасность |
| `src/admin/servers/rag` | Системный RAG API (`api/`: `signed.py`, `routers/search.py`, `routers/runtime.py` → `rag-api`), поисковый движок (`engine/`) и воркеры обработки документов (`workers/documents/`) и векторизации (`workers/vectors/`) |
| `src/admin/document_processing` | [Общий формат документа](../rag/document-processing.md), постраничный каскад и контрольные точки для клиента и сервера |
| `src/admin/client/backend` | [Локальный API рабочей станции](../../src/admin/client/README.md#локальный-api-и-запуск-без-окна) с самостоятельным и управляемым запуском, состоянием сеанса, загрузкой документов и защищённой связью с сервером |
| `src/admin/client/frontend/desktop` | Оболочка Avalonia на .NET 10. [Экраны администратора](../../src/admin/client/frontend/desktop/Features) (включая `Features/Workstation/` с `ModelPackagesView`, диагностикой и настройками обработки) обращаются только к локальному API (`127.0.0.1`, заголовок `X-Local-Secret`) без прямого доступа к серверу, токенам и TLS-ключам. Независимая сборка и комплекты (`artifacts/client/<rid>/<configuration>/`) описаны в [src/admin/client/README.md](../../src/admin/client/README.md). Установщик Windows поставляет Avalonia. Проверки интерфейса находятся в [tests/desktop](../../tests/desktop) |

## Связи сервисов

Путь документа начинается в [очереди Avalonia](../../src/admin/client/frontend/desktop/Features/Uploads/UploadQueueView.axaml). [Локальный сервис](../../src/admin/client/backend/documents/pipeline.py) выбирает для каждого файла оригинал RAW или оригинал с результатом PROCESSED. Оба варианта проходят через [подписанную загрузку](../rag/document-processing.md#подписанная-загрузка-v2). [Реестр](storage.md#отдельный-реестр-документов) связывает оригинал в MinIO с редакцией, результатами обработки и публикацией. Поиск использует применимые фрагменты опубликованных поколений. Каталог административного API показывает опубликованные редакции реестра, а `GET /api/documents/registry` — все редакции. [Инструкция администратора](../rag/rag.md) описывает загрузку и повторную обработку.

[Сборщик на хосте](../deploy/monitoring.md) передаёт показатели проекта через каталог `.monitoring`. Только административный API получает его на чтение. Доступ к Docker остаётся у оператора хоста.

Административный клиент обращается к `caddy-app`. После проверки сертификата запрос поступает в `app-server`. Индексацию выполняет `vector-worker`. Knowledge Agent получает материалы через [драйверы API-коннектора](connectors.md#драйверы-знаний) (`rag-connector` → `caddy-rag` → `rag-api`). Рантайм отдельно отправляет [подписанные отчёты и заявки](admin-api.md) через внутренний шлюз `caddy-rag` в `rag-api`. Состояние ядра находится в отдельной базе `runtime_db` того же кластера PostgreSQL. Прямого подключения к административным хранилищам у него нет. См. [топологию](../security/network.md).

`root-ca` выполняется однократно, распределяет сертификаты по выделенным томам и сохраняет закрытый ключ центра в `root_ca_data`. Рантайм читает только `agent_runtime_rag_certs`. Ключ чтения корпуса доступен драйверу в `rag_driver_certs`. Согласованный перенос прежней пары описан в [правилах перехода](storage.md).

`admin-device-renewal` подписывает сертификаты продления по запросу административного API через Unix-сокет. Контейнер работает без подключения к сетям Docker и хранит пару своего CA и журнал продлений в `admin_device_renewal_private`. Caddy и административный API читают открытый сертификат из `admin_device_renewal_ca`.
