# Finance AI Admin для Windows x64

Клиент использует WPF на .NET 10. Установщик содержит интерфейс и локальный Python-сервис. На компьютере пользователя не требуются WebView, Node.js, .NET SDK или отдельный Python. Для конвертации офисных документов по-прежнему нужен LibreOffice. Для входа требуется доступ к административному API и установленным согласно правилам проекта сертификатам.

## Установка

Запусти FinancialAdmin-Setup-x64.exe. По умолчанию установщик размещает клиент в %LOCALAPPDATA%\Programs\FinancialAIAdmin и создаёт ярлык Finance AI Admin в меню «Пуск». Перед обновлением закрой приложение. Удаление доступно в разделе установленных приложений Windows.

Старая сборка Admin client устанавливалась отдельно. Установщик не меняет её файлы. Клиент использует https://admin.finance-ai.site для входа и первичной настройки 2FA. Сертификаты Windows и состояние регистрации устройства остаются на месте после удаления.

## Обзор и состояние

После входа клиент показывает активных агентов, заявки, очередь текущего сеанса и последние события аудита. Сводку можно открыть через Finance AI или «Домой». Если прав на раздел нет или сервис недоступен, отсутствие данных обозначается отдельно.

Под надписью «Администратор» три индикатора. Первый показывает подключение к серверу, второй — результат проверки сертификата, третий — выполнение запросов и обработку документов. Наведи курсор на значок ⓘ справа от надписи, чтобы увидеть порядок индикаторов, или на отдельный сегмент, чтобы узнать его текущий статус. Серый цвет у сертификата означает, что подтверждения пока нет.

Во время сеанса раз в 30 секунд и при обновлении сводки клиент вызывает `GET /api/local/auth/mtls/status?probe=true`. Локальный сервис проверяет `GET /api/auth/mtls/status` через действующий транспорт mTLS без передачи токена. Ответ содержит `connected` и `certificate_verified`. При недоступности сервера значение `certificate_verified` равно `null`. Без параметра `probe` доступен прежний локальный статус.

## Сборка из корня репозитория

Нужны Windows x64, PowerShell, Python 3.14 x64, .NET 10 SDK и NSIS 3 с Unicode. Пример использует отдельное окружение Python и стандартный путь установки NSIS.

```powershell
python -m venv src/admin_client/backend/build/pack-env
$python = (Resolve-Path src/admin_client/backend/build/pack-env/Scripts/python.exe).Path
& $python -m pip install -r src/admin_client/backend/requirements.txt pyinstaller==6.22.3
./src/admin_client/backend/build_all.ps1 -Python $python -MakeNSIS "C:\Program Files (x86)\NSIS\makensis.exe"
```

Результат лежит в `src/admin_client/backend/dist/FinancialAdmin-Setup-x64.exe`. Скрипт выводит SHA-256. Подпись Authenticode в локальную сборку не входит.

## Проверка

```powershell
dotnet build src/admin_client/native -c Release
dotnet run --project tests/native -c Release
python -m pytest tests/test_admin_client_backend.py tests/test_admin_client_bff.py tests/test_admin_client_windows_enrollment_ipc.py tests/test_admin_client_zero_trust.py
```

Для pytest используй окружение разработки с корневыми зависимостями. Для ручной проверки без установки скопируй собранный admin-backend.exe в backend/dist/client/backend/FinancialAdmin.exe и запусти FinancialAdmin.exe.

Клиент запускает backend\FinancialAdmin.exe с аргументом `--port 0` и случайным SIDECAR_IPC_SECRET. Сервис занимает порт на 127.0.0.1 и сообщает его через stdout. Запросы к /api/local/ содержат X-Local-Secret. Сессионные токены, подпись и обращения к серверу остаются в Python. При закрытии приложения закрывается stdin сервиса. Windows Job Object ограничивает время жизни дочерних процессов.
