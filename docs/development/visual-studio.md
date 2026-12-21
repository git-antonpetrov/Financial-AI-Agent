# Проекты Visual Studio и внешние команды

Открой [Financial-AI-Agent.slnx](../../Financial-AI-Agent.slnx) для всего репозитория или выбери один из [профилей](../../solutions/). В таблице C означает Admin.Client, S — Admin.Servers, D — DocumentProcessing, R — AgentRuntime, K — Connectors, P — Platform, U — Tools, T — Tests. Все строки входят в общее решение. Для файлов внутри нескольких каталогов действует самое точное совпадение пути из [реестра](../../solutions/coverage.csv). Например, файлы Java и сборка Office относятся к Workstation, хотя их путь начинается с scripts.

## Навигация в Solution Explorer

В представлении **Solution** раздел Source Code повторяет дерево `src`, Documentation соответствует `docs`, а Scripts и Tests сохраняют иерархию своих каталогов. В **File System** видны физические пути на диске.

В общем решении и в [Admin.Client](../../solutions/Admin.Client.slnx) открой **Source Code → Admin → Client**. Дальше выбери нужную ветку.

- **Frontend → WPF → FinancialAdmin** открывает проект оболочки из `src/admin/client/frontend/wpf`.
- **Frontend → Desktop → FinancialAdmin** открывает оболочку Avalonia. Для проверки без рабочего профиля выбери **Tests → Desktop → FinancialAdmin.Tests**.
- **Backend → Local Backend → API → auth.py** ведёт к `src/admin/client/backend/api/auth.py`. Внутри проекта Python путь начинается с каталога модуля. Элемент `Link` в проекте задаёт отображаемый путь, а `Include` указывает на исходный файл.
- **Scripts → Windows → Installer → installer.nsi** ведёт к сценарию установщика в `src/admin/client/scripts/windows/installer`.

Виртуальные папки используют английские названия с пробелами и сохраняют аббревиатуры. В общем решении Automation объединяет средства автоматизации, Configuration собирает общие настройки. Корневые `README.md` и `LICENSE` находятся в Documentation → Repository, файл `docker-compose.yml` в Configuration → Containers, а `pyproject.toml` в Configuration → Code Quality. Имена файлов остаются исходными. Первый столбец таблицы охвата содержит ключи реестра. Правила обновления описывает [проектный навык](../../.agents/skills/visual-studio/SKILL.md).

### Изменения при открытом решении

При редактировании существующих исходников запускать генератор не нужно. Чтобы следить за правками в открытых документах, в настройках Visual Studio в разделе **Среда → Документы** включи обнаружение внешних изменений и их автоматическую загрузку. При несохранённых правках IDE может запросить подтверждение.

При добавлении, переносе или удалении файлов сначала обнови индекс Git и проверь охват командой `python scripts/check_solutions.py`. Если изменился состав решений или проектов, выполни `python scripts/check_solutions.py --write` и повтори проверку. Генератор оставляет совпадающие файлы и их время изменения нетронутыми, включая файлы с окончаниями строк CRLF. Например, добавление модуля в существующий проект Python обновляет только его `.pyproj`. Visual Studio может предложить перезагрузить изменённый проект.

Явные ссылки `Compile` и `Link` учитывают границы вложенных проектов и имена виртуальных папок. Маска `**/*.py` захватила бы также неотслеживаемые модули, локальные окружения и исходники соседних проектов. Генератор записывает папки проекта и идентификаторы проектов в формате Visual Studio 2026. Для проверки на чистой копии открой решение, сохрани всё, закрой IDE и проверь `git status --short` и `python scripts/check_solutions.py`.

### Локальные файлы

В любом решении открой **Configuration → Local**. Здесь есть две ссылки на файлы относительно корня репозитория.

- **.env** открывает локальные настройки. Если файла нет, создай в корне репозитория копию шаблона **Configuration → Development → .env.example** с именем `.env`. Существующий файл не перезаписывай. Для подготовки окружения см. [локальный запуск](../deploy/local.md).
- **Data → gcp-service-account.json** открывает ключ сервисной учётной записи GCP по пути `data/gcp-service-account.json`, если он уже есть на машине. Остальные файлы каталога `data/` доступны в представлении **File System**.

Git игнорирует `.env` и `data/`. В `.slnx` хранятся только относительные пути. Генератор не обходит каталог `data/`, не читает и не создаёт локальные файлы. После клонирования решение открывается и без них. Ссылки на отсутствующие файлы станут доступны для открытия, когда файлы появятся на диске.

### Имена проектов Python

Visual Studio показывает имя файла без расширения `.pyproj`. [Генератор](../../scripts/check_solutions.py) использует ключ реестра для вычисления `ProjectGuid`. При переименовании проекта сохраняй ключ и обновляй отображаемое имя в генераторе.

| Проект в Solution Explorer | Ключ реестра |
| --- | --- |
| Admin API | `Admin.Api` |
| Admin Package | `Admin.Package` |
| Agent Runtime Services | `Runtime` |
| Certificate Services | `Pki` |
| Document Processing Pipeline | `Documents` |
| Document Worker | `Rag.Documents` |
| Local Backend | `Admin.Backend` |
| Python Tests | `Tests` |
| RAG API | `Rag.Api` |
| Repository Tools | `Tools` |
| Service Connectors | `Connectors` |
| Shared Libraries | `Common` |
| Shared Server Modules | `Admin.Shared` |
| Solution Generator | `Solutions` |
| Vector Worker | `Rag.Vectors` |
| Workstation Tools | `Workstation` |

## Средства разработки

- Для всех девяти решений нужны поддержка SLNX и средства разработки Python. Для общего решения, C и T нужны также классические приложения .NET, SDK с поддержкой .NET 10 и Windows Desktop Runtime 10. Конфигурация для сверки — Visual Studio Enterprise 2026 18.13.12514.329, Python Tools, .NET SDK 11.0.101 и Windows Desktop Runtime 10.0.16. Это конкретный набор компонентов, нижняя граница версий не измерялась.
- FinancialAdmin, FinancialAdmin.Smoke и FinancialAdmin.Tests — проекты C# у исходников. В обычной сборке участвуют проекты .NET, которые присутствуют в выбранном решении. Для отладки тестов выбери FinancialAdmin.Tests стартовым проектом и поставь точку останова в Program.Main. Для окна с настоящим IPC нужен собранный комплект, запуск отдельной оболочки из bin не подготавливает Python.
- Python-файлы связаны с проектами из [solutions/python](../../solutions/python/). Для запусков и отладки выбери локальный интерпретатор соответствующего проекта. Для импорта src.* рабочий каталог и путь поиска должны указывать на корень репозитория. Используй отдельные окружения с requirements.txt соответствующего сервиса. Для pytest нужны корневые зависимости, pytest и [тестовые службы](../../tests/README.md). Профиль T подключает исходники, проект Python Tests доступен во всех профилях. При открытии проекта тесты не запускаются.
- Для модулей с относительными импортами используй команду python -m из терминала, для отладки отдельного процесса — подключение отладчика Python. Ищи Dockerfile в разделе соответствующего сервиса. SQL, Java, XML, PowerShell, Bash, NSIS, спецификации, конфигурации и манифесты открываются для просмотра и правки в папках решения. Их исполнение, сборка и проверка выполняются внешними инструментами. Отладка этих форматов отдельными расширениями не входит в проверку.

## Проверка среды

В Visual Studio Enterprise 18.13.2 команда `devenv.com /Build` для Admin.Client возвращает код 0 даже при ошибках загрузки проектов Python с кодом `0x8000FFFF`. Открой решение через **Open a project or solution** и проверь, что в **Solution Explorer** доступны исходники каждого проекта. При таком открытии проекты Python загружаются. Сборку клиента проверь отдельно командой `dotnet build src/admin/client/frontend/wpf -c Release`.

В терминале Visual Studio перейди в корень репозитория и активируй окружение выбранного сервиса. Проверь путь к интерпретатору командой `python -c "import sys; print(sys.executable)"` и сравни его с выбранным в **Python Environments**. Команда `python -m pip check` проверяет совместимость установленных зависимостей. Если в окружении нет pip, используй `uv pip check --python <путь-к-интерпретатору>`. Для проверки поиска модулей выполни `python -c "from importlib.util import find_spec; assert find_spec('src.common')"`. Она не запускает сервер.

Проекты Python исключены из обычной сборки, стартовый файл в них не задан. Для запуска проверки используй команду из таблицы в активированном окружении. Для проверки интерфейса с отладчиком открой общее решение, Admin.Client или Tests, выбери FinancialAdmin.Tests и нажми F5. Тестовая программа использует имитацию локального API.

Для PowerShell и NSIS используй Windows, для Bash и systemd — Linux. Проверка синтаксиса Bash не требует запуска служб. SQL при открытии и сборке решения не выполняется. Миграции Runtime предназначены для PostgreSQL. Для переноса из SQLite используется отдельная утилита `scripts/maintenance/migrate_runtime_sqlite.py`.

## Таблица охвата

Рабочий каталог `.` означает корень репозитория для команды проверки. При запуске через Compose рабочий каталог собственных образов Python — `/app`. Используй команды контейнеров только в подготовленном изолированном окружении. Копировать их из описания в локальный терминал без конфигурации служб не требуется. Для запуска обоих HTTP-сервисов используется `uvicorn <модуль>:app --host 0.0.0.0 --port 8000 --proxy-headers` внутри соответствующего контейнера.

Одинаковые команды можно выполнить один раз для всей группы строк. `compileall` проверяет синтаксис Python без исполнения программ. `bash -n` проверяет синтаксис конкретного файла. В столбце проверки указана воспроизводимая команда, а не утверждение об успешном запуске сервиса. Команды со сборкой используют свободный выходной каталог на чистой копии.

| Проект | Исходник | Язык | Профили | Рабочий каталог | Проверка | Зависимости и запуск |
|---|---|---|---|---|---|---|
| `FinancialAdmin` | `src/admin/client/frontend/wpf` | C#, XAML, ICO | C T | `.` | `dotnet build src/admin/client/frontend/wpf -c Release` | .NET 10 SDK, Windows x64. Точка входа App.xaml. Для отладки с IPC нужен комплект с backend/FinancialAdmin.exe. |
| `FinancialAdmin.Smoke` | `src/admin/client/frontend/smoke` | C# | C T | `.` | `dotnet build src/admin/client/frontend/smoke -c Release` | Диагностика запуска локального API, .NET 10 SDK. |
| `FinancialAdmin` | `src/admin/client/frontend/desktop` | C#, AXAML | C T | `.` | `dotnet build src/admin/client/frontend/desktop -c Release` | .NET 10 SDK, Avalonia. [Запуск с локальным API](../../src/admin/client/README.md). |
| `FinancialAdmin.Tests` | `tests/desktop` | C# | C T | `.` | `dotnet test tests/desktop/FinancialAdmin.Tests.csproj -c Release` | .NET 10 SDK, xUnit, Avalonia.Headless. |
| `FinancialAdmin.Tests` | `tests/native` | C# | C T | `.` | `dotnet run --project tests/native -c Release` | Консольный стенд WPF и IPC на Windows. Параметры снимков описаны в [эталонах](client-baseline/screens/README.md). |
| `Admin.Backend` | `src/admin/client/backend` | Python | C T | `.` | `python -m pytest tests/admin_client` | main.py --port 0 запускает самостоятельный локальный API. Нужны зависимости backend и одноразовый секрет из родительского процесса. Для управления через stdin укажи --mode managed. Прямой запуск без секрета завершается. |
| `ClientPackaging` | `src/admin/client/scripts/backend/build.ps1` | PowerShell, PyInstaller | C T | `.` | `python -m pytest tests/admin_client` | В Windows выполнить ./src/admin/client/scripts/backend/build.ps1 -Python $python. Скрипт использует admin-backend.spec и windows-version.txt. Тесты проверяют параметры упаковки. |
| `ClientPackaging` | `src/admin/client` | PowerShell, NSIS | C T | `.` | `python -m pytest tests/admin_client` | В Windows scripts/windows/build.ps1 вызывает сборку Python, обработчика и WPF, затем makensis с installer.nsi. Нужны NSIS 3 Unicode и средства сборки обработчика. Сам установщик не запускать для проверки. |
| `Admin.Api` | `src/admin/servers/app` | Python | S T | `.` | `python -m pytest tests/admin_server` | app-server, Uvicorn с src.admin.servers.app.app:app на 8000. Нужны PostgreSQL, Redis и сертификаты. |
| `Admin.Shared` | `src/admin/servers` | Python | S T | `.` | `python -m pytest tests/admin_server` | Пакет servers и shared обслуживают API и воркеры. Проверяются доступ к данным, безопасность и маршруты администратора. |
| `Admin.Shared` | `src/admin/servers/shared` | Python | S T | `.` | `python -m pytest tests/document_processing` | Договорённости по хранению документов, PostgreSQL и MinIO. Библиотеку проверяют через потребителей. |
| `Admin.Shared` | `src/admin/servers/rag/engine` | Python | S T | `.` | `python -m pytest tests/rag` | Поиск и подготовка контекста, используется RAG API и векторным обработчиком. Модели и ChromaDB нужны для живого поиска. |
| `Admin.Shared` | `src/admin/servers/rag/workers/shared` | Python | S T | `.` | `python -m pytest tests/document_processing` | Общие модули воркеров. pdf_publication.py принимает путь от родительского процесса для отдельной проверки PDF. |
| `Rag.Api` | `src/admin/servers/rag/api` | Python | S T | `.` | `python -m pytest tests/rag` | rag-api, Uvicorn с src.admin.servers.rag.api.app:app на 8000. Читает опубликованные поколения. |
| `Rag.Documents` | `src/admin/servers/rag/workers/documents` | Python | S T | `.` | `python -m pytest tests/document_processing` | document-worker, python -m src.admin.servers.rag.workers.documents.worker. Обработка очереди с доступом к PostgreSQL и MinIO. |
| `Rag.Vectors` | `src/admin/servers/rag/workers/vectors` | Python | S T | `.` | `python -m pytest tests/rag` | vector-worker, python -m src.admin.servers.rag.workers.vectors.worker. Для индексации нужны модели и ChromaDB. |
| `Documents` | `src/admin/document_processing` | Python | C S D U T | `.` | `python -m pytest tests/document_processing` | Библиотеки artifacts, contracts, extractors, pipeline и packages. Проверяются на учебных документах и через обработчики. |
| `Documents` | `src/admin/document_processing/ocr` | Python | C S D U T | `.` | `python -m pytest tests/document_processing` | OCR, отдельный набор зависимостей ocr/requirements.txt и веса. Тесты с моделями требуют подготовленного окружения. |
| `Documents` | `src/admin/document_processing/correction` | Python | C S D U T | `.` | `python -m pytest tests/document_processing` | Локальная коррекция, отдельный correction/requirements.txt. Для вывода нужны установленные веса. |
| `Runtime` | `src/agent_runtime` | Python | R T | `.` | `python -m pytest tests/agent_runtime` | Клиентская команда python -m src.agent_runtime обрабатывает строку из stdin. Отдельные режимы чтения источника RAG и подтверждения операций. Для работы нужны настроенные службы и учебная БД. |
| `Runtime` | `src/agent_runtime/api` | Python | R T | `.` | `python -m pytest tests/agent_runtime` | API и фоновая обработка. Модули src.agent_runtime.api.server и src.agent_runtime.api.healthcheck. Требуются доверенный издатель и профиль среды. |
| `Runtime` | `src/agent_runtime/agents` | Python | R T | `.` | `python -m pytest tests/agent_runtime` | Supervisor, аналитика, цифровой рубль и знания. Задания, инструменты, llm, shared и storage проверяются через сценарии рантайма. |
| `Runtime` | `src/agent_runtime/privacy` | Python | R T | `.` | `python -m pytest tests/privacy` | Обезличивание, контроль вывода и раскрытие. Проверка на учебных данных. |
| `Runtime` | `src/agent_runtime/enclave` | Python, Gramine, JSON | R T | `.` | `python -m pytest tests/gramine` | build_manifest.py формирует манифест при сборке. agent-runtime запускает python -I -B /app/src/agent_runtime/enclave/bridge.py, мост вызывает gramine-direct runtime. Linux amd64, Unix-сокеты. Проверки Direct не подтверждают SGX. |
| `Runtime` | `src/agent_runtime/storage/migrations` | PostgreSQL | R T | `.` | `python -m pytest tests/agent_runtime/test_runtime_postgres.py` | 001_initial.sql и 002_domains.sql выполняются в изолированной БД PostgreSQL. Проверяются журнал миграций и блокировки. |
| `Connectors` | `src/connectors` | Python | K T | `.` | `python -m pytest tests/connectors` | Общий образ. Проверка доступности через python -m src.connectors.probe. Сокеты и параметры определяет Compose. |
| `Connectors` | `src/connectors/api` | Python | K T | `.` | `python -m pytest tests/connectors` | connector-api, профиль connectors. python -m src.connectors.service при CONNECTOR_KIND=api. Драйверы и доступ задаются каталогом. |
| `Connectors` | `src/connectors/browser` | Python | K T | `.` | `python -m pytest tests/connectors` | connector-browser, профиль connectors. Тот же модуль service, CONNECTOR_KIND=browser. Для браузера действует список разрешённых источников. |
| `Connectors` | `src/connectors/mcp` | Python | K T | `.` | `python -m pytest tests/connectors` | connector-mcp, профиль connectors. Тот же модуль service, CONNECTOR_KIND=mcp. Нужны драйверы MCP. |
| `Connectors` | `src/connectors/api/knowledge.py` | Python | K T | `.` | `python -m pytest tests/connectors` | rag-connector в профиле connectors вызывает python -m src.connectors.api.knowledge rag. tavily-driver в профиле web вызывает python -m src.connectors.api.knowledge tavily. Для второго требуется доступ к внешнему сервису. |
| `Common` | `src/common` | Python | C S D R K P U T | `.` | `python -m pytest tests/connectors` | Библиотеки llm и wire проверяются через клиент модели и протокол коннекторов. |
| `Common` | `src/common/storage` | Python | C S D R K P U T | `.` | `python -m pytest tests/infra` | PostgreSQL и Redis, тесты настроек транспорта и фабрик. |
| `Common` | `src/common/security` | Python | C S D R K P U T | `.` | `python -m pytest tests/security` | Общие проверки безопасности и журналирование из logging тестируются через служебные модули. |
| `Pki` | `src/pki` | Python | P U T | `.` | `python -m pytest tests/security` | В контейнере root-ca запускается python bootstrap_pki.py. Используются core и защищённые тома, выпуск на машине разработчика не нужен. |
| `Pki` | `src/pki/issue_admin_device.py` | Python, SQLite | P U T | `.` | `python -m pytest tests/admin_server/test_admin_device_issuance.py` | Журнал выпуска во временном каталоге. Ручной выпуск удостоверения по запросу устройства. Требует изолированного CA и разрешения на выпуск. |
| `Pki` | `src/pki/renew_admin_device.py` | Python, SQLite | P U T | `.` | `python -m pytest tests/admin_server/test_admin_device_renewal_signer.py` | Тестовый журнал продления. admin-device-renewal запускает python renew_admin_device.py с отдельными томами и Unix-сокетом, без сети. |
| `Infrastructure` | `src/infra` | Compose, конфигурации | P T | `.` | `python -m pytest tests/infra` | Общие тесты сетей, ролей и контейнеров. Службы управляются средствами внешнего окружения. |
| `Infrastructure` | `src/infra/storage/postgres` | PostgreSQL, sh, JSON | P T | `.` | `python -m pytest tests/document_processing/test_document_registry.py` | document_registry.sql проверяется на тестовой PostgreSQL 15. postgres-wrapper.sh и init_app_roles.sh предназначены только для контейнера. pg_hba.conf задаёт доступ. pgadmin_servers.json используется pgadmin в профиле tools. |
| `Infrastructure` | `src/infra/storage/minio` | sh, JSON | P T | `.` | `python -m pytest tests/infra` | document-storage-init вызывает /bin/sh /setup.sh для document-user.sh с document-policy.json. Только с отдельным хранилищем MinIO. |
| `Infrastructure` | `src/infra/caddy` | Caddyfile | P T | `.` | `python -m pytest tests/infra/test_caddy_config.py` | caddy-app и caddy-rag читают соответственно Caddyfile.app и Caddyfile.rag, сертификаты передаются из томов. |
| `Infrastructure` | `src/infra/vertex_egress` | HAProxy | P T | `.` | `python -m pytest tests/infra` | vertex-egress использует haproxy.cfg. Проверка стенда с TLS выделена в smoke_vertex_egress.py. |
| `Workstation` | `scripts/workstation` | Python | C D U T | `.` | `python -m pytest tests/document_processing` | processor.py принимает задания обработчика, benchmark_rag.py измеряет качество на подготовленном наборе. Для прогона нужны локальные пакеты. |
| `Workstation` | `scripts/workstation/build_processor.py` | Python | C D U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Собирает переносимый обработчик Windows с Python, OCR, коррекцией и POI. Зависит от средств загрузки и сборки. |
| `Workstation` | `scripts/workstation/prepare_ocr.py` | Python | C D U T | `.` | `python -m pytest tests/document_processing/test_ocr_preparation.py` | Подготовка весов OCR в отдельный каталог. Для реальной загрузки нужен доступ к источнику. |
| `Workstation` | `scripts/workstation/prepare_correction.py` | Python | C D U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Подготовка модели коррекции для локальной обработки. Требует весов и зависимостей коррекции. |
| `Workstation` | `scripts/workstation/build_signed_package.py` | Python | C D U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Сборка автономного подписанного пакета. Внешний запуск с отдельными полномочиями на подпись. |
| `Workstation` | `scripts/workstation/poi/build.py` | Python, XML | C D U T | `.` | `python scripts/workstation/poi/build.py` | JAVA_HOME на JDK 21, Maven 3.9 в PATH, доступ к зависимостям pom.xml. DOCUMENT_POI_HOME должен указывать на свободный каталог. javac и jlink вызываются из скрипта. |
| `Workstation` | `scripts/workstation/poi/OfficeReader.java` | Java | C D U T | `.` | `python -m pytest tests/document_processing/test_poi.py` | Чтение образцов Office. Нужны собранный комплект POI, JDK и тот же DOCUMENT_POI_HOME. Без них возможен пропуск. |
| `Tools` | `scripts` | Python, Bash | P U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Зависимости scripts/requirements.txt, отдельная среда хоста. Назначение команд описано в [справочнике](../../scripts/README.md). |
| `Tools` | `scripts/deploy` | Bash, Python | P U T | `.` | `python -m pytest tests/infra/test_deployment_orchestrator.py` | setup_env.py и deploy_prod.py проверяются с тестовыми ресурсами. deploy_prod.sh подготавливает окружение выпуска, deploy_github.sh обслуживает ограниченный SSH-вход. Выпуск не входит в проверку. |
| `Tools` | `scripts/deploy/bootstrap_host.sh` | Bash | P U T | `.` | `bash -n scripts/deploy/bootstrap_host.sh` | Первичная подготовка хоста. setup_volumes.sh создаёт тома LUKS, unlock_volumes.sh открывает их, lib/paths.sh задаёт пути. Проверять каждый файл через bash -n, без исполнения. |
| `Tools` | `scripts/maintenance/migrate_runtime_sqlite.py` | Python, SQLite, PostgreSQL | P U T | `.` | `python -m pytest tests/agent_runtime/test_runtime_import.py` | Перенос из SQLite в PostgreSQL. Проверка использует временные копии и тестовую целевую БД. |
| `Tools` | `scripts/monitoring` | Python, systemd | P U T | `.` | `python -m pytest tests/infra/test_monitoring_collector.py` | collect_metrics.py вызывается по таймеру financial-monitoring@.timer через одноимённый service. Для сбора на хосте нужны Linux и Docker. |
| `Tools` | `scripts/security/build_knowledge_catalog.py` | Python | P U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Формирует каталог знаний. Для использования на стенде нужна конфигурация драйверов. |
| `Tools` | `scripts/security/sign_connector_catalog.py` | Python | P U T | `.` | `python -m pytest tests/connectors/test_sign_connector_catalog.py` | Подпись каталога проверяется на тестовых данных, ключи в конфигурации IDE не задаются. |
| `Tools` | `scripts/security/issue_admin_device_cert.sh` | Bash | P U T | `.` | `bash -n scripts/security/issue_admin_device_cert.sh` | Операторская обёртка выпуска удостоверения. Проверка только синтаксическая. |
| `Tools` | `scripts/security/setup_2fa.py` | Python | P U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Регистрация второго фактора. Не запускать в обычной сборке, результат содержит чувствительные данные. |
| `Solutions` | `scripts/check_solutions.py` | Python | U T | `.` | `python scripts/check_solutions.py` | Стандартная библиотека Python и Git. Отдельная запись файлов по явной команде с --write. |
| `Tests` | `tests` | Python | C S D R K P U T | `.` | `python -m pytest` | Все собираемые pytest проверки. Общие настройки в pytest.ini и tests/conftest.py. Для интеграционных сценариев нужны тестовая БД и зависимости проекта. |
| `Tests` | `tests/helpers` | Python | C S D R K P U T | `.` | `python -m pytest tests/agent_runtime` | Фикстуры PostgreSQL, Redis, сертификатов, документов и моделей. core_vertex.py используется для сценариев ядра, не подключать рабочие учётные данные. |
| `Tests` | `tests/benchmarks` | Python | C S D R K P U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | benchmark_privacy.py запускается отдельно на подготовленном наборе. Компиляция не измеряет производительность. |
| `Tests` | `tests/smoke` | Python | C S D R K P U T | `.` | `python -m compileall -q -x '[/\\]build[/\\]' scripts tests src` | Группа отдельных программ, требования перечислены ниже. Компиляция не запускает контейнеры. |
| `Containers` | `docker-compose.yml` | Dockerfile, Compose, YAML | C S D R K P U T | `.` | `python -m pytest tests/infra/test_docker_compose_config.py` | Определения сборки и запуска сервисов. Проверка файла без запуска контейнеров. Отдельные профили connectors, web и tools. |
| `Automation` | `.github` | YAML | P U T | `.` | `python scripts/check_solutions.py` | Наличие файлов CI, CD и Dependabot в решениях. Содержимое workflow исполняет GitHub Actions. Локальная проверка состава не запускает выпуск. |
| `Admin.Package` | `src/admin/__init__.py` | Python | C S D U T | `.` | `python -m pytest tests/admin_client` | Маркер пакета src.admin в папке решения. Импорт проверяется через тесты клиента. |
| `Tests` | `tests/admin_client` | Python | C S D R K P U T | `.` | `python -m pytest tests/admin_client` | Локальное API, профиль и IPC клиента. Используются общие фикстуры pytest. |
| `Tests` | `tests/admin_server` | Python | C S D R K P U T | `.` | `python -m pytest tests/admin_server` | Серверные маршруты, доступ и регистрация. Используются общие фикстуры pytest. |
| `Tests` | `tests/agent_runtime` | Python | C S D R K P U T | `.` | `python -m pytest tests/agent_runtime` | Доменные контракты и задания. Используются общие фикстуры pytest. |
| `Tests` | `tests/connectors` | Python | C S D R K P U T | `.` | `python -m pytest tests/connectors` | Драйверы, каталоги и транспорт. Используются общие фикстуры pytest. |
| `Tests` | `tests/document_processing` | Python | C S D R K P U T | `.` | `python -m pytest tests/document_processing` | Обработка, документы и модели. Используются общие фикстуры pytest. |
| `Tests` | `tests/e2e` | Python | C S D R K P U T | `.` | `python -m pytest tests/e2e` | Сквозные уровни tier1–tier3 на тестовых данных. Используются общие фикстуры pytest. |
| `Tests` | `tests/gramine` | Python | C S D R K P U T | `.` | `python -m pytest tests/gramine` | Gramine Direct и мосты в Linux. Используются общие фикстуры pytest. |
| `Tests` | `tests/infra` | Python | C S D R K P U T | `.` | `python -m pytest tests/infra` | Проверки инфраструктуры и целостности решений, включая test_solutions.py. Используются общие фикстуры pytest. |
| `Tests` | `tests/privacy` | Python | C S D R K P U T | `.` | `python -m pytest tests/privacy` | Обезличивание и восстановление данных. Используются общие фикстуры pytest. |
| `Tests` | `tests/rag` | Python | C S D R K P U T | `.` | `python -m pytest tests/rag` | Поиск и правовые редакции. Используются общие фикстуры pytest. |
| `Tests` | `tests/security` | Python | C S D R K P U T | `.` | `python -m pytest tests/security` | Сертификаты, подписи и аудит на учебных данных. Используются общие фикстуры pytest. |

## Дополнительные сценарии

- [Сборка клиента](../../src/admin/client/README.md) требует отдельного окружения Python для Windows. Переменная PowerShell `$python` обозначает путь к его интерпретатору. Собранный самостоятельный процесс проверяется командой `python tests/smoke/smoke_workstation.py src/admin/client/backend/dist/standalone/admin-backend.exe` с временным профилем и учебными сертификатами. Сборка установщика из [CI](../../.github/workflows/ci.yml) вызывает `./src/admin/client/scripts/windows/build.ps1 -MakeNSIS $makensis`, где `$makensis` указывает на исполняемый файл NSIS. Для полного комплекта используются зависимости сборки обработчика и внешние источники пакетов.
- [Дымовые проверки](../../tests/smoke/) запускаются отдельно как модули `python -m tests.smoke.<имя>` с параметрами конкретного стенда. К сервисам относятся smoke_storage, smoke_chroma_storage, smoke_document_storage, smoke_document_services, smoke_document_upload, smoke_core, smoke_dynamic и smoke_vertex_egress. Для этих сценариев проверь наличие Docker, учебных данных и доступность требуемых сервисов. smoke_workstation и smoke_installed_processor требуют собранного приложения или обработчика. smoke_ocr и smoke_correction требуют соответствующих моделей. Проверяй точку входа файла перед запуском, некоторые модули предоставляют функции для других сценариев.
- Для [настроек репозитория](../../solutions/coverage.csv) используются папки Configuration, Documentation и Automation. При изменении границ проектов сверь реестр, таблицу охвата и [обновление решений](#изменения-при-открытом-решении). Сверь изменения в XML, не добавляя локальные параметры IDE. Новый язык требует явного выбора проекта или папки, команды проверки и среды выполнения.
