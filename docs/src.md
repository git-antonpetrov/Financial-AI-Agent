# Каталог src

`src/connectors` содержит три отдельных сервиса и временный драйвер. Контракт находится в `src/common/connector_wire.py`, исполнение в ядре — в `src/agent_runtime/external.py` и `dynamic.py`. [Схема взаимодействия](connectors.md) использует HTTP через Unix-сокеты.

Настоящий документ показывает, какой каталог за что отвечает. Общие библиотеки лежат в `src/common`. Сервисы не импортируют друг друга напрямую через чужие пакеты: граница между ними проходит через HTTP, Redis и тома сертификатов.

---

## 1. Дерево

```mermaid
flowchart LR
    subgraph edge ["Граница"]
        Caddy["caddy"]
    end
    Vertex["Vertex AI"]
    subgraph control ["Управление"]
        Admin["admin_server"]
        Client["admin_client"]
        Runtime["agent_runtime"]
    end
    subgraph trust ["Доверие"]
        Pki["pki"]
        Common["common"]
    end
    subgraph money ["Симуляция"]
        Sim["simulations"]
    end
    Caddy --> Admin
    Caddy --> Sim
    Client --> Caddy
    Runtime --> Caddy
    Runtime --> Common
    Admin --> Common
    Sim --> Common
    Pki --> Admin
    Pki --> Sim
    Runtime --> Vertex
    Admin --> Vertex
```

---

## 2. Каталоги

| Каталог | Что внутри |
| --- | --- |
| `src/caddy` | `Caddyfile`. Публичный вход на `10.90.10.10` с сертификатом платформы и mTLS. Внутренние имена слушают адреса мостов. `/health` отвечает только на `127.0.0.1` внутри контейнера |
| `src/pki` | Контейнер корневого центра. `bootstrap_pki.py` выпускает сертификаты, `core` хранит ключ корня и подписывает запросы. После выпуска контейнер завершается |
| `src/common` | Код, который подключают несколько сервисов: журнал, клиент Redis, разбор CRL, клиент LLM, мелкие криптографические помощники, параметры TLS для asyncpg и общий пакет `smart_contracts` (`SmartContractSandbox`, `ContractContext`, `SandboxExecutionError`) |
| `src/admin_server/fastapi` | Административный API: вход, JWT, TOTP, RBAC, журнал аудита, документы RAG |
| `src/admin_server/vectors` | Воркер нарезки документов, запись в MinIO и ChromaDB |
| `src/admin_server/core` | Общий для сервера и воркера журнал |
| `src/admin_client/backend` | Локальный API рабочей станции: загрузка документа, подпись, проверка сертификата, связь с сервером |
| `src/admin_client/native` | [Клиент Windows](../src/admin_client/README.md) на WPF и .NET 10. Запускает локальный API и управляет его временем жизни |
| `src/agent_runtime/tools`, `src/agent_runtime/adapters` | [Финансовые инструменты](tools.md), проверка прав и выбор подключений. HTTP-клиенты симуляций подключаются по конфигурации. |
| `src/agent_runtime` | Контейнерное Python-приложение LangGraph (без Gramine). [Внутренний API](runtime-api.md) и [CLI](runtime.md#локальный-запуск-supervisor) используют общий `execution.py` и Supervisor. Сервис проверяет подписанный контекст в `service_auth.py` и исполняет задачи через `jobs.py`. В подсети `agent_runtime_net` обращается к `admin_server` и `simulations` через Caddy по mTLS и напрямую к Vertex AI через LiteLLM и Google ADC. В `rag/`, `bank/`, `invest/`, `digital/` и `analytics/` лежат подграфы и предметные адаптеры, в `shared/` — инструменты PKI, вызов модели, блокировка потоков и SQLite-checkpointer, а в `privacy/` — единая подсистема защиты ПДн и секретов, `EgressValidator`, привязки подтверждений §13 и шифрование SQLite-состояния без отдельной БД профиля. Точки вызова в `src/admin_server/fastapi` (`/api/llm/analyze`, `/api/llm/find_repealed`) и `src/admin_server/vectors` (`get_embeddings_google`) находятся вне контура Этапа 2. |
| `src/simulations/api` | Единый шлюз банка, инвестиций и цифрового рубля |
| `src/simulations/db` | Три базы и их модели: `bank`, `invest`, `digital_ruble`. Скрипты наполнения лежат в `scripts` каждой базы |
| `src/simulations/workers` | Закрытие дня: `bank_eod`, `invest_eod`, `digital_eod`, общая блокировка `advisory_lock.py` |
| `src/simulations/smart_contracts` | Совместимые реэкспорты песочницы и контекста из `src/common/smart_contracts` для симуляции и тестов |
| `src/simulations/core` | Подписи квитанций, проверка цепочки, программная проверка анклава и оракула, шифрование полей в таблицах |

---

## 3. Как сервисы связаны

Административный клиент ходит на Caddy. Caddy проверяет клиентский сертификат и передаёт запрос на `admin-server`. К банковскому шлюзу Caddy ходит по внутренним именам.

Инвестиционный подграф вызывает `/invest/*` шлюза симуляции через Caddy. Вклады, накопительные и брокерские счета используют штатные транзакции симуляции. Учебные биржевые поручения обслуживает адаптер `invest/` с локальным SQLite. [Инвестиционная ветка](runtime.md#инвестиции)

Подграф цифрового рубля (`digital/`) читает кошелёк, историю и контракты через `/ruble/*`. Пополнение, вывод, переводы и активацию контрактов он отправляет через Caddy по mTLS и проверяет подписанные квитанции. Каталог `catalog.json`, автор декларативных спецификаций, компилятор и песочница `SmartContractSandbox` из `src/common/smart_contracts` готовят контракт и проверяют сценарии без денежных проводок до согласия пользователя. Шлюз симуляции принимает события оракула, а воркер `digital_eod` выполняет расчёт. [Цифровой рубль](runtime.md#цифровой-рубль-и-смарт-контракты)

Подграф `analytics/` использует интерфейсы HTTP-чтения тех же доменов и таблицы снимков в `AGENT_RUNTIME_STATE_DB`. Расчёт остатков и потоков выполняется в рантайме. Supervisor и CLI передают проверенного владельца, а ответ показывает охват каждого источника. [Аналитик](runtime.md#аналитик)

`root-ca` работает как одноразовый контейнер. Он заполняет тома `ca_public`, `admin_certs`, `bank_certs`, `edge_certs`, `caddy_internal_certs`, `agent_runtime_certs`, `enclave_certs`, `postgres_certs`, `redis_certs` и `minio_certs`. Том `admin_client_certs` служит для действующих PEM-комплектов, выпущенных ранее. Приватный ключ корневого центра остаётся в `root_ca_data`. [Выпуск сертификата для рабочего места Windows](deploy/vds.md#подключение-административной-рабочей-станции-windows)

`admin-device-renewal` подписывает сертификаты продления по запросу административного API через Unix-сокет. Контейнер работает без подключения к сетям Docker и хранит пару своего CA и журнал продлений в `admin_device_renewal_private`. Caddy и административный API читают открытый сертификат из `admin_device_renewal_ca`.

Шлюз симуляции и воркеры читают свои базы через роли `bank_app`, `invest_app` и `digital_app`. Пароли этих ролей задаются отдельно от `POSTGRES_PASSWORD`.

Подпись анклава и подпись оракула проверяет код в `src/simulations/core/crypto`. Это проверка подписи в процессе, а не отдельный аппаратный процессор.
