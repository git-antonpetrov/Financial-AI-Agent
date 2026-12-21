# Financial AI Agent

Платформа финансового ИИ-агента с оркестрацией на LangGraph, базой знаний (RAG), обработкой документов, контуром защиты персональных данных и настольной рабочей станцией администратора.

## Возможности

- **Финансовый ИИ-агент** — обработка пользовательских запросов через LangGraph с подключаемыми внешними инструментами (API, Browser, MCP) без пересборки ядра.
- **База знаний (RAG) и документы** — загрузка, распознавание (OCR), локальная коррекция, индексация и версионированный поиск по нормативным и справочным документам.
- **Безопасность и приватность** — защита персональных данных, шифрование при хранении и передаче, ролевой доступ (RBAC), аудит действий и двухфакторная аутентификация.
- **Рабочая станция администратора** — настольное приложение на `.NET 10` (оболочка Avalonia и клиент Windows WPF) с локальным Python API для управления базой знаний, документами, пользователями, заявками и мониторингом.
- **Автоматизация** — локальный запуск через Docker Compose, проверки в `CI Pipeline` и развёртывание на VPS через `CD Pipeline`.

## Быстрый старт

### Visual Studio на Windows

Через **Open a project or solution** открой [Financial-AI-Agent.slnx](Financial-AI-Agent.slnx) для всего репозитория или одно из [профильных решений](solutions/). Например, [Admin.Client.slnx](solutions/Admin.Client.slnx) объединяет клиент и его проверки. Оба представления используют одни и те же исходники и проекты. [Таблица охвата](docs/development/visual-studio.md) указывает рабочий каталог, зависимости и команды для каждой группы.

- Для `.slnx` нужна Visual Studio с поддержкой этого формата. Конфигурация для проверки — Visual Studio Enterprise 18.13.12514.329. Для `.csproj` нужны **.NET desktop development** и SDK .NET 10, для `.pyproj` — **Python development**.
- Если проект помечен как несовместимый, посмотри причину в **Output** и проверь компоненты в Visual Studio Installer. Список доступных SDK показывает `dotnet --list-sdks`. Смешанные решения открывай в Visual Studio. В терминале и CI запускай `dotnet` для конкретного проекта.
- В **Python Environments** выбери локальный интерпретатор с зависимостями нужного сервиса. Используй отдельные окружения для сервисов. Для общего pytest в CI используется Python 3.11. Выполняй команды с импортами `src.*` из корня репозитория. Если импорт не найден, сверь выбранный интерпретатор, рабочий каталог и установленные пакеты.
- Для отладки интерфейса на учебных данных выбери `FinancialAdmin.Tests` как **Startup Project** и нажми F5. Для полноценного запуска клиента нужен [комплект с локальным API](src/admin/client/README.md). Скрипты выпуска, миграции, управление ключами и развёртывание выполняются отдельно от сборки решений.

Проверить соответствие решений таблице из корня можно без IDE командой `python scripts/check_solutions.py`.

### Локальный запуск стека

Требуются Docker, Docker Compose v2 и Python 3.11+.

1. Создай файл окружения и сгенерируй локальные секреты:

```bash
cp .env.example .env
python scripts/deploy/setup_env.py
```

2. Для работы с моделями Google Vertex AI укажи `VERTEX_PROJECT` в `.env` и помести ключ сервисного аккаунта в `data/gcp-service-account.json`.

3. Запусти сервисы:

```bash
docker compose up -d --build
```

Подробности по локальной среде, пакетам моделей и дополнительным профилям Compose см. в [docs/deploy/local.md](docs/deploy/local.md).

### Настольный клиент (.NET 10 и локальный Python API)

Сборка и тесты оболочки Avalonia (Windows, macOS ARM64, Linux x64):

```bash
dotnet build src/admin/client/frontend/desktop/FinancialAdmin.csproj -c Release
dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release
```

Независимая публикация оболочки и Python-бэкенда в `artifacts/client/<rid>/<configuration>/` (подробнее в [src/admin/client/README.md](src/admin/client/README.md)):

```bash
python src/admin/client/scripts/frontend/build.py --rid win-x64 --configuration Release
python src/admin/client/scripts/backend/build.py --rid win-x64 --configuration Release
```

Клиент Windows WPF и контрактные тесты IPC:

```powershell
dotnet build src/admin/client/frontend/wpf -c Release
dotnet run --project tests/native -c Release
```

### Тесты и проверки

```bash
python -m pytest
ruff check src scripts tests
```

## Структура репозитория

| Каталог | Назначение |
| --- | --- |
| [`src/admin`](src/admin) | Административный контур: сервер (`servers`), настольный клиент (`client`) и обработка документов (`document_processing`) |
| [`src/agent_runtime`](src/agent_runtime) | Ядро финансового агента, защита ПДн и среда запуска |
| [`src/connectors`](src/connectors) | Сервисы подключения внешних инструментов и источников данных |
| [`src/common`](src/common) | Общие библиотеки для Python-сервисов |
| [`src/pki`](src/pki) | Внутренний удостоверяющий центр и выпуск сертификатов |
| [`src/infra`](src/infra) | Конфигурация инфраструктуры (`caddy`, `storage`, `vertex_egress`) |
| [`scripts`](scripts/README.md) | Скрипты развёртывания, мониторинга, безопасности и сборки клиента |
| [`tests`](tests/README.md) | Автоматические тесты Python, `.NET`, smoke-проверки и замеры |
| [`docs`](docs/README.md) | Техническая документация проекта |

## Документация

Вся подробная документация по архитектуре, безопасности и эксплуатации вынесена в [`docs/`](docs/README.md):

- [Архитектура и сервисы](docs/architecture/src.md) — устройство модулей, API, рантайм, коннекторы и хранилища
- [RAG и обработка документов](docs/rag/rag.md) — загрузка, OCR, коррекция и индексация
- [Безопасность](docs/security/network.md) — сеть, PKI, шифрование и защита ПДн
- [Развёртывание на VPS](docs/deploy/vps.md) — подготовка сервера, окружение и мониторинг
- [Тесты](tests/README.md) и [скрипты](scripts/README.md) — запуск проверок и операционные утилиты

## Лицензия

Проприетарное ПО. Все права защищены — см. [LICENSE](LICENSE).
