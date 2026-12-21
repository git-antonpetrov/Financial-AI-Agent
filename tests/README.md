# Автоматические проверки

В каталоге собраны модульные, интеграционные, контрактные, сквозные и дымовые проверки проекта. Общие фикстуры pytest расположены в [conftest.py](conftest.py), вспомогательные модули — в [helpers/](helpers).

## Структура каталогов

| Каталог | Область проверок |
| --- | --- |
| `admin_client/` | Локальный Python sidecar, BFF, IPC, Zero-Trust, хранилища ключей, настройки станции, загрузка, пакеты моделей, архитектурные границы и упаковка (`test_architecture.py`, `test_packaging.py`) |
| `admin_server/` | Административный API, аутентификация, RBAC, CORS, дашборд, выпуск и продление сертификатов устройств |
| `agent_runtime/` | Рантайм LangGraph, домены (банк, инвестиции, цифровой рубль, аналитика, знания), очередь заданий, смарт-контракты, инструменты и адаптеры |
| `connectors/` | Коннекторы API/Browser/MCP, протокол обмена, динамический каталог, подпись каталогов и клиент LLM |
| `document_processing/` | Извлечение текста, офисные форматы, Apache POI, PDF, OCR, локальная коррекция, очередь и загрузка документов |
| `rag/` | Гибридный лексический и семантический поиск, правовые редакции, классификация, структура и метаданные векторов |
| `privacy/` | Модуль `privacy`: детекция, псевдонимизация, egress-валидатор, раскрытие, сроки действия и привязки подтверждений |
| `security/` | 2FA/TOTP, JWT, ротация токенов, PKI, Root CA, CRL, TLS/mTLS, шифрование данных в покое и журнал аудита |
| `gramine/` | Мост Unix-сокетов, запуск рантайма и воркеров в Gramine Direct |
| `infra/` | Docker Compose, Caddy, роли PostgreSQL, Redis, оркестратор выпуска, сборщик мониторинга и согласованность зависимостей |
| `e2e/` | Сквозные сценарии уровней `tier1`–`tier3` |
| `desktop/` | Модульные, интерфейсные и интеграционные тесты оболочки Avalonia на .NET 10 (`FinancialAdmin.Tests`, xUnit, Avalonia.Headless) |
| `native/` | Контрактные тесты клиента WPF и IPC на .NET 10 |
| `smoke/` | Дымовые сценарии с одноразовыми контейнерами Docker, собранным sidecar и весами моделей |
| `benchmarks/` | Контрольные замеры модуля `privacy` и финансовых инструментов |
| `helpers/` | Общие тестовые модули (`pg_support`, `memory_redis`, `crypto_material`, `pdf_sample`, `core_scenario`, `core_vertex`, `worker_stub`) |

## Запуск проверок

Полный прогон Python-тестов (требуется Python 3.11 и `TEST_POSTGRES_DSN` одноразового PostgreSQL 15, см. [.github/workflows/ci.yml](../.github/workflows/ci.yml)):

```bash
python -m pytest
```

Профильный прогон по разделу или файлу:

```bash
python -m pytest tests/admin_client
python -m pytest tests/infra/test_deployment_orchestrator.py
```

Изолированный прогон без серверных фикстур `tests/conftest.py`:

```bash
python -m pytest --noconftest tests/admin_client/test_architecture.py tests/admin_client/test_packaging.py
python -m pytest --noconftest tests/admin_client tests/document_processing/test_source_formats.py
```

Сборка и тесты оболочки Avalonia (.NET 10, Windows/macOS/Linux):

```bash
dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release
dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release
```

Клиент Windows WPF и контрактные тесты IPC (.NET 10):

```powershell
dotnet build src/admin/client/frontend/wpf -c Release
dotnet run --project tests/native -c Release
```

Дымовые сценарии и замеры запускаются из корня репозитория:

```bash
python tests/smoke/smoke_storage.py
python tests/smoke/smoke_core.py
python -m tests.benchmarks.benchmark_privacy
```
