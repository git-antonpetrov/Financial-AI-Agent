# Локальный API клиента WPF

Описание относится к контрольному снимку `1bfc913`. [Действующий контракт IPC](../../../src/admin/client/README.md#совместимость-ipc-версии-1) описывает запуск и восстановление подписки.

[Приложение](../../../src/admin/client/backend/app.py) подключает восемь [модулей маршрутов](../../../src/admin/client/backend/api/). В таблицах указаны полные локальные пути. Имена потребителей без расширения обозначают файлы C# в native (`2cc5208:src/admin/client/frontend/wpf/`). Столбец «Обмен» показывает вход → ответ. У GET вход передаётся в пути и строке запроса, у POST по умолчанию в JSON. Прочерк означает отсутствие тела или параметров. Если размер не указан, обработчик не вводит своего верхнего предела. Длины строк измеряются в символах.

## Общие условия

- LocalApi.cs (`2cc5208:src/admin/client/frontend/wpf/LocalApi.cs`) принимает только пути под `/api/local/` на порту запущенного процесса на `127.0.0.1`. Прокси, cookie и переходы по перенаправлениям выключены. [Фильтр IPC](../../../src/admin/client/backend/ipc/middleware.py) требует `X-Local-Secret` текущего запуска на всех маршрутах. Непустой Origin, `Sec-Fetch-Site: cross-site`, неверный или отсутствующий секрет дают 403 с текстом. Для пропущенных запросов действует `Cache-Control: no-store`.
- Успех по умолчанию 200. Ошибка проверки параметров FastAPI даёт 422, неизвестный путь 404, неподдерживаемый метод 405. Необработанное исключение может дать 500. HTTP-ошибка в WPF представлена `ApiException`. Таймаут и разрыв транспорта не имеют собственного HTTP-кода. Указанные в таблицах ошибки дополняют общие.
- Время указано в секундах в порядке WPF / исходящий вызов Python. Прочерк во второй позиции означает отсутствие запроса к административному API. Таймаут исходящего вызова относится к отдельной попытке. У WPF нет общего автоматического повтора. «Чтение» допускает повтор запроса, данные между чтениями могут меняться. Отмена ожидания сама по себе не гарантирует остановку серверной операции.
- «IPC» в правах означает, что для самого локального обработчика вход не требуется. Имена вида `DOCUMENTS_READ` соответствуют `Permission` в [серверных маршрутах](../../../src/admin/servers/app/routers/). Для них обязательны сеанс администратора по HTTPS и серверная проверка права. Запросы идут через mTLS. Для заявок и аудита дополнительная локальная зависимость `AuthorizedClient` возвращает 401 ещё до обращения к серверу.
- **Стандартный запрос** к серверу сохраняет метод и удаляет `/local` из пути, кроме явно отмеченной замены POST на PUT. [Транспорт](../../../src/admin/client/backend/remote/transport.py) при первом 401 может обновить токен через `POST /api/auth/refresh` (10 с) и повторить запрос один раз, включая POST. Сверяет поколение сеанса. **Стандартные ошибки** для этих строк включают 401 при отсутствии или истечении сеанса, код отказа сервера (в том числе 403 при недостатке прав, 422 при неверном запросе) и 502 при обработанной ошибке связи или клиента. Реестр дополнительно возвращает 503 при недоступности хранилища. Локальная обёртка заменяет подробности серверного отказа.

## Доступ и регистрация

[Сеанс](../../../src/admin/client/backend/remote/session.py) сохраняет токены внутри Python. Для входа и привязки `username` по умолчанию равен `admin`. Адрес проверяет `remote/server_url.py`. Ответы привязки содержат чувствительные данные и не подходят для журналирования.

| Метод и путь | Обмен | Права и внешний вызов | Время | Повтор и ошибки | WPF |
|---|---|---|---|---|---|
| `POST /api/local/auth/login` | LoginRequest (server_url, username, password, otp_code по умолчанию пуст) → status, username, role, server_url | IPC, POST /login с данными формы | 180 / 15 | Новый вход, одноразовый код нельзя использовать дважды. 400 адрес, 401 отказ входа, включая обработанные сетевые ошибки, 502 прочие ошибки клиента | Access |
| `GET /api/local/auth/status` | — → is_authenticated, server_url, username, role, has_ca_cert, has_client_cert | IPC | 180 / — | Чтение, общие ошибки | MainWindow |
| `POST /api/local/auth/logout` | — → status=ok | IPC, POST /api/auth/logout при наличии обоих токенов и адреса | 180 / 5 | Повтор очищает сеанс. Локальная очистка предшествует вызову, сетевой сбой может остаться без сообщения | MainWindow |
| `POST /api/local/auth/2fa/pair` | Pair2FARequest (username, password, необязательный server_url) → TwoFactorPairResponse | IPC, POST /api/auth/2fa/pair | 180 / 10 | Не повторять автоматически. 400 адрес, 401 отказ, 502 связь | AccessPairing |
| `GET /api/local/auth/mtls/status` | probe=false → настройки mTLS, пути, отпечаток, состояние сеанса. При true добавляются connected и certificate_verified | IPC для снимка. Для пробы нужен сеанс, GET /api/auth/mtls/status без Bearer | 180 / — или 10 / 4 при probe=true | Чтение. 401 при потере сеанса. Отказ проверки может дать 200 с false, недоступность — с null в certificate_verified | Overview через LocalApi.HealthRoute |
| `GET /api/local/security/enrollment` | — → supported, active, pending и сведения об удостоверении при наличии | IPC | 180 / — | Чтение, 422 ошибка регистрации | AccessEnrollment |
| `POST /api/local/security/enrollment/request` | query replace_pending=false → request_id, csr_pem, csr_sha256 | IPC, ключ Windows | 180 / — | Возвращает ожидающий запрос или создаёт ключ. true заменяет запрос. 422 ошибка регистрации | AccessEnrollment |
| `POST /api/local/security/enrollment/install` | WindowsEnrollmentInstallRequest (request_id 1–128, certificate_pem 1–32768) → thumbprint, expires_at | IPC, ожидающий запрос. При активном сеансе выход | 180 / 5 при выходе | После установки проверить состояние, прежний запрос потреблён. 422 ошибка регистрации | AccessEnrollment |
| `POST /api/local/security/enrollment/renew` | — → status=not_due либо renewed с thumbprint, expires_at | Сеанс, POST /api/auth/device-certificate/renew с CSR и доказательством, сервер требует SUPERADMIN, TOTP и mTLS | 180 / 15 | Повторно использует ожидающий CSR, при 401 возможен один повтор после обновления токена. 401 нужен вход, 422 регистрация, 502 прочие отказы сервера или связи | AccessEnrollment |

## Заявки, аудит и мониторинг

Везде действуют стандартный запрос и стандартные ошибки. Ответы по заявкам и аудиту описаны в [схемах сервера](../../../src/admin/servers/app/db/schemas.py). Изменение статуса заявки и передача документа выполняются раздельно.

| Метод и путь | Обмен | Право | Время | Повтор и дополнительные ограничения | WPF |
|---|---|---|---|---|---|
| `GET /api/local/agent-requests` | — → массив AgentRequestResponse | REQUESTS_READ | 25 / 12 | Чтение. Сервер по умолчанию отдаёт первые 50, локальных параметров страниц нет | DashboardRequests, Overview |
| `POST /api/local/agent-requests/approve` | AgentBatchRequest (request_ids, массив целых) → BatchActionResponse (status) | REQUESTS_MANAGE | 180 / 12 | Сервер требует минимум один ID. Повтор может добавить запись аудита | DashboardRequests |
| `POST /api/local/agent-requests/reject` | AgentBatchRequest (request_ids, массив целых) → BatchActionResponse (status) | REQUESTS_MANAGE | 180 / 12 | Сервер требует минимум один ID. Перед повтором проверить результат и текущий статус | DashboardRequests |
| `GET /api/local/audit/logs` | limit=50, offset=0, необязательные actor, action, status → AuditLogListResponse | AUDIT_READ | 25 для limit=5, иначе 180 / 12 | Чтение. На сервере limit 1–200, offset ≥ 0 | Overview, Dashboard |
| `GET /api/local/audit/verify` | — → AuditVerifyResponse | AUDIT_VERIFY | 180 / 12 | Повторная проверка журнала | Dashboard |
| `GET /api/local/monitoring` | — → Monitoring | MONITORING_READ | 25 / 12 | Чтение | Monitoring |

## Каталог, реестр и серверная очередь

Везде действуют стандартный запрос и стандартные ошибки. [Каталог](../../../src/admin/servers/app/routers/dashboard.py) и [реестр](../../../src/admin/servers/app/routers/document_registry.py) различаются. Параметры страницы в IPC — limit 1–50 (по умолчанию 50, для реестра 20) и offset ≥ 0 (по умолчанию 0, на сервере максимум 2147483647). Для каталога status по умолчанию пустой, допустимы applicable, not_applicable, informational и unknown. Параметр revision всегда UUID.

| Метод и путь | Обмен | Право | Время | Повтор и дополнительные ошибки | WPF |
|---|---|---|---|---|---|
| `GET /api/local/documents` | Страница, status → DocumentPage (total, items с revision_id, document_id, filename, file_hash, created_at, published_at, publication=published, legal_status) | DOCUMENTS_READ | 180 / 12 | Чтение, 503 каталог недоступен | KnowledgeBase |
| `POST /api/local/documents/search` | Страница и status в URL, CatalogSearch (q 1–100) в теле → DocumentPage | DOCUMENTS_READ | 180 / 12 | Чтение, 503 каталог недоступен | KnowledgeBase |
| `GET /api/local/documents/history` | Страница → HistoryPage (total, items) | AUDIT_READ | 180 / 12 | Чтение, 503 история недоступна | KnowledgeBase |
| `GET /api/local/documents/processing-limit` | — → limit | DOCUMENTS_READ | 180 / 12 | Чтение | Workstation |
| `POST /api/local/documents/processing-limit` | ServerLimit (строго целый limit 1–32) → limit | DOCUMENTS_WRITE, PUT /api/documents/processing-limit | 180 / 12 | Устанавливает абсолютное значение. Повтор может затереть параллельную настройку | Workstation |
| `GET /api/local/documents/registry` | Страница → total, items без текста | DOCUMENTS_READ | 180 / 12 | Чтение | KnowledgeBase |
| `GET /api/local/documents/registry/{revision}` | UUID → карточка с деталями публикации или последнего успешного результата | DOCUMENTS_READ | 180 / 12 | Чтение, 404 нет редакции | RevisionCard |
| `GET /api/local/documents/registry/{revision}/status` | UUID → элемент реестра без чтения артефакта | DOCUMENTS_READ | 180 / 12 | Опрос, 404 нет редакции | Documents |
| `GET /api/local/documents/registry/{revision}/original` | UUID → application/octet-stream, блоки IPC по 65536 байт | DOCUMENTS_READ | 900 / 12 | Повтор скачивает с начала, 404 нет редакции. Обрыв потока возможен после 200 | RevisionCard |
| `POST /api/local/documents/registry/{revision}/confirm-review` | UUID, ReviewConfirmRequest (review_result_id, items 1–5000: block_id, span_start, span_end, text до 4096) → status=queued и result_id | DOCUMENTS_WRITE | 180 / 12 | Подтверждает все спорные фрагменты. 404 нет редакции, 409 конфликт версий или состояния, 422 неверное тело | RevisionCard |
| `POST /api/local/documents/registry/{revision}/cancel` | UUID, без тела → status=cancelled | DOCUMENTS_WRITE | 180 / 12 | Отменяет queued или needs_review и сохраняет оригинал и публикацию. 404 нет редакции, 409 обработка уже началась или задание завершено | KnowledgeBase |
| `POST /api/local/documents/registry/{revision}/{action}` | UUID, action=reprocess или reindex, без тела → status=queued | DOCUMENTS_WRITE | 180 / 12 | Может запустить новое задание. 404 действие или задание не найдено, 409 конфликт состояния | RevisionCard |

## Передача документов и рабочая станция

| Метод и путь | Обмен | Права и внешний вызов | Время | Повтор и ошибки | WPF |
|---|---|---|---|---|---|
| `POST /api/local/process` | multipart (agent_name, reason, file) → job_id, filename | Сеанс, активное удостоверение Windows, подпись и сертификат записи RAG для передачи | 7200 / фоновые операции отдельно | Каждая отправка создаёт новое локальное задание. 400 агент, 401 сеанс, 413 размер, 422 поля или удостоверение | Documents, в том числе из DashboardRequests |
| `GET /api/local/progress/{job_id}` | Строковый идентификатор → text/event-stream | IPC, известное задание | 180 до заголовков, далее до отмены / — | Очередь читается с удалением, 404 нет задания | Documents через LocalApi.ProgressAsync |
| `GET /api/local/workstation` | — → настройки, диагностика, models, message | IPC | 180 / — | Чтение, общие ошибки | Workstation |
| `POST /api/local/workstation` | Operation → состояние станции с сообщением | IPC, доступ к локальным файлам и источнику пакета для загрузки | 7200, install и repair без общего срока / — | diagnose читает, save перезаписывает, остальные операции проверять по состоянию перед повтором. 409 занят ресурс, 422 данные или сбой операции | Workstation |
| `GET /api/local/workstation/progress` | Обязательный model → file, received, total либо пустой объект | IPC | 3 / — | Опрос, 422 неизвестная модель | Workstation через LocalApi.TransferAsync |

- [Приём файла](../../../src/admin/client/backend/api/uploads.py) проверяет agent_name (main, bank, invest, digital) и reason (по умолчанию пустой, до 500 символов). В `jobs.submit` передаются только путь и клиент. Размер файла проверяется при копировании блоками по 5 МиБ, предел 100 МиБ. Успешный ответ подтверждает постановку задания. Ошибки последующей обработки передаются через SSE.
- [Передача](../../../src/admin/client/backend/documents/upload.py) использует GET /api/auth/public-key (подключение 5 с, чтение 10 с) и подписанные операции POST /api/v2/rag/uploads (5 и 120 с). Локальный обработчик ограничен 3600 с. Повтор с маркером незавершённой передачи может восстановить состояние на сервере. Гарантии однократного выполнения произвольного повторного POST /api/local/process нет.
- [События задания](../../../src/admin/client/backend/documents/progress.py) содержат status, message, при обработке filename, при успехе result с upload_id, revision_id, processing_state, route и fallback. При done, completed, error или skipped запись удаляется перед выдачей события. Невостребованные завершённые задания старше часа очищаются раз в пять минут. Два подписчика конкурируют за одну очередь.
- [Operation](../../../src/admin/client/backend/api/workstation.py) требует строгие типы и запрещает лишние поля. Обязательное действие action принимает diagnose, save, install, repair, verify, benchmark, rollback или remove. Остальные поля имеют значения по умолчанию — location=server (также local), model=qwen3-vl-2b (также qwen3-vl-4b, qwen3-vl-8b-instruct, qwen3-vl-8b-thinking), limit=1 (целое 1–32). Контрольный прогон ограничен 900 с. Для загрузки модели через Hub используется таймаут 120 с, для подписанного пакета — 10 с на подключение и 90 с на чтение.

## Остальные потребители

| Потребитель | Что использует |
|---|---|
| [Тесты API](../../../tests/admin_client/api/) | test_auth.py — вход, состояние, выход, заявки и загрузка. test_enrollment.py — регистрация и загрузка. test_reports.py — отчёты, проба mTLS, аудит, лимит, каталог и поиск. test_registry.py — реестр и лимит. test_uploads.py — приём файла, события и прогресс модели |
| [Тесты IPC](../../../tests/admin_client/ipc/), [заданий](../../../tests/admin_client/documents/test_jobs.py) и [станции](../../../tests/admin_client/workstation/test_workstation_api.py) | test_access.py проверяет отказы при передаче и подписке, test_wpf.py сверяет строки WPF. Тесты заданий связывают process с progress, тесты станции вызывают workstation |
| [Проверки безопасности](../../../tests/security/test_zero_trust_compliance_remediation.py) | Журнал, проверка журнала и снимок mTLS |
| Стенд WPF (`2cc5208:tests/native/Program.cs`) | Подмена HTTP для входа, состояния, выхода, продления, пробы, обзора, мониторинга, списка заявок, аудита, каталога, реестра, обоих лимитов, загрузки, SSE и моделей. Подмена не проверяет ответы реального сервера |
| [Проверка собранной станции](../../../tests/smoke/smoke_workstation.py) | Чтение и изменение workstation, чтение workstation/progress, проверка 403 без секрета. [Проверка передачи документа](../../../tests/smoke/smoke_document_upload.py) использует Python-клиент загрузки напрямую |
| [Сборка](../../../src/admin/client/scripts/windows/build.ps1), упаковка Python (`2cc5208:src/admin/client/scripts/backend/build.ps1`), [CI](../../../.github/workflows/ci.yml) | Скрипты собирают исполняемые файлы. CI запускает smoke_workstation.py для самостоятельного файла и комплекта с обработчиком |
| [Руководство клиента](../../../src/admin/client/README.md), [обработка документов](../../rag/document-processing.md) | Запуск и секрет IPC, каталог и история, команды проверки, операции станции и счётчики прогресса |

Встроенные маршруты FastAPI `/openapi.json`, `/docs`, `/docs/oauth2-redirect` и `/redoc` находятся вне пространства WPF. На них также действует фильтр IPC. У прикладного клиента нет вызова этих страниц.
