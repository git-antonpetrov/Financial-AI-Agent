# Финансовые инструменты рантайма

Здесь описаны 50 статических контрактов учебных веток. Новые инструменты подключаются через [подписанные каталоги API, Browser и MCP](connectors.md) без расширения этого реестра.

## Граница исполнения

[Внутренний API](runtime-api.md) проверяет подписанный запрос. Обработчик задания передаёт владельца в общий для сервиса и CLI модуль `execution.py`. Supervisor выбирает ветку, доменный код валидирует намерение и хранит состояние операции. Владелец задаётся доверенным контекстом. Модель не назначает владельца, права или транспорт.

Путь финансового вызова внутри `src/agent_runtime` выглядит так.

1. Банковская, инвестиционная или цифровая сессия либо аналитический источник формирует запрос к известному инструменту.
2. `tools/registry.py` разрешает идентификатор по замороженному каталогу. В `tools/contracts.py` определены версии, модели входа и результата, эффект, правила раскрытия и повторов. Денежные поля используют точные представления.
3. `tools/policies.py` и `tools/connections.py` проверяют владельца, права, состояние подключения, ограничения и требуемые возможности. Полномочия определяют, кому разрешено действие. Capabilities описывают, что поддерживает конкретное подключение. Нужны обе проверки.
4. `tools/executor.py` передаёт адаптеру проверенные поля и контекст вызова. Восстановление псевдонимов ограничено разрешёнными полями и областью [privacy](privacy.md). Согласие на раскрытие, подтверждение действия и авторизация у провайдера имеют разное назначение.
5. Адаптер переводит результат во внутреннюю схему. Исполнитель проверяет ответ, применяет политику защиты данных и возвращает `ToolExecutionResult`. Граф использует нормализованные данные. Внешний текст остаётся недоверенным, включая комментарии к операциям. Доступ к LLM проходит через проверку исходящих данных.
6. `ToolAuditRecord` связывает вызов с идентификатором корреляции, результатом проверок, подключением, длительностью и статусом. Признак `external_called` отмечает передачу управления адаптеру. Факт зачисления или исполнения заявки устанавливается отдельно по результату провайдера.

Инструмент обозначает операцию, например `bank.get_statement.v1`. Провайдер представляет источник услуги. Подключение связывает конкретный доступ к провайдеру с владельцем и доменом. Адаптер переводит схему данных и статусы, а транспорт доставляет запрос. Реестры подключений и адаптеров создаются в процессе. При неоднозначности требуется явно разрешённый выбор. Переключение провайдера при повторе финансового действия запрещено.

## Режимы запуска

[Параметры окружения](env.md) читаются при сборке контекста. Compose передаёт пустые значения финансовых URL и путей TLS при отсутствии настроек. В `.env.example` приведён явный учебный комплект. Для отключения всех финансовых интеграций даже при наличии этого комплекта задай в окружении процесса следующие значения.

```dotenv
AGENT_RUNTIME_BANK_PROVIDER=disabled
AGENT_RUNTIME_INVEST_PROVIDER=disabled
AGENT_RUNTIME_DIGITAL_PROVIDER=disabled
AGENT_RUNTIME_INVEST_PAPER_ENABLED=false
```

При проверке без RAG можно отдельно указать `AGENT_RUNTIME_RAG_PROVIDER=disabled`. Требования к ключам, постоянному состоянию, подписанным запросам и конфигурации модели сохраняются. Для локальной проверки конфигурации на чистом клоне без физического `.env` используй `docker compose --env-file .env.example config --quiet` (в `docker-compose.yml` файл `.env` подключён с `required: false`). В полном Compose остаются общие зависимости инфраструктуры. Отключение адаптера не удаляет и не останавливает сервис симуляций.

Для учебного подключения укажи URL, CA, сертификат и ключ клиента и сертификат подписи сервера из соответствующего комплекта. Неполный комплект или неизвестное имя провайдера считаются ошибкой конфигурации. Для доступа только на чтение установи `AGENT_RUNTIME_<DOMAIN>_READ_ONLY=true`. При подключённой инвестиционной симуляции явно отключи paper-торговлю, если она не нужна. Проверка готовности процесса не гарантирует доступность внешних организаций.

Без подключённого провайдера запросы к веткам `bank`, `invest` и `digital` дают `branch_unavailable`. При отсутствии подключённых финансовых провайдеров и отсутствии сохранённых исторических снимков `execution.py` не подключает `AnalyticsRuntime`, и Supervisor также возвращает `branch_unavailable`. Если есть хотя бы один подключённый источник или сохранённые снимки, `AnalyticsRuntime` работает в режиме только чтения и возвращает `analytics_read` (включая частичную сводку с состоянием каждого источника, временем снимка и признаком использования истории) либо `analytics_error` при невозможности собрать ни одного среза. Отсутствующий остаток не входит в сумму. Источники работают только на чтение. Локальные расчёты выполняются в аналитическом графе. RAG и Vertex имеют собственные границы.

## Подтверждение и сбои

При подготовке домен фиксирует существенные параметры, владельца, подключение, срок и хэш проекта. Подтверждение относится к этому проекту. При возобновлении проверяются сохранённые параметры и действующие ограничения. Изменение условий требует нового проекта. В инвестициях принятие заявки и исполнение сделки различаются. У цифрового рубля доступность каталога и контрактов зависит от провайдера.

Повтор подписанного запроса, повтор задания и повтор операции у провайдера имеют разные идентификаторы и гарантии. Состояние домена и подтверждений хранится вместе с другими SQLite-хранилищами рантайма. После возможной отправки потеря ответа требует сверки. Запись об отправке не даёт права повторить списание. При отсутствии безопасной сверки исход остаётся неопределённым. Банк перед повторной отправкой перепроверяет согласие. Для инвестиционной операции с истёкшим или использованным согласием разрешено только чтение квитанции при наличии такой возможности.

Коды в `tools/errors.py` различают отсутствие подключения, отключение, временный отказ, неоднозначность, неподдерживаемую операцию, отказ в доступе, необходимость авторизации, подтверждения или согласия, конфликт повтора, таймаут и неопределённый исход. Проверяй код, состояние и данные результата. Успешная доставка ответа сама по себе не подтверждает финансовый эффект.

## Подключение следующего провайдера

1. Выбери поддерживаемые контракты из матрицы. Реализуй `ProviderAdapter` из `adapters/base.py`, включая `build_trusted_connection` и `execute`. Укажи действительные возможности, ограничения и допустимые права. Определи преобразование идентификаторов, сумм, валют, статусов и ошибок. Фиксируй семантику повторов до разрешения записи.
2. Зарегистрируй адаптер и соответствующее доверенное подключение при сборке контекста в `adapters/wiring.py`. Текущий запуск из окружения ориентирован на один HTTP-комплект на домен. Реестр позволяет передать несколько подключений программно. Постоянного пользовательского каталога пока нет.
3. Для официального API используй `OfficialApiProviderContract`. Для будущего MCP Т-Инвестиций сопоставляй только разрешённые операции через `McpProviderContract`. Для внешнего браузера организуй отдельный исполнитель по `BrowserExecutorContract` с ограничением адресов и действий. Эти протоколы описывают будущие стыки. Реальных подключений, браузера, клиентского сервера и хранилища учётных данных в ядре нет.
4. Для новой операции добавь схемы, `ToolSpec`, полномочия, привязки подтверждения, правила privacy, доменную обработку и проверяемое сопоставление с методом адаптера. Обнови матрицу. Для замены реализации существующего контракта доменный смысл сохраняется.
5. Прогони одинаковые сценарии с учебным HTTP-транспортом и независимым форматом в `python -m pytest tests/test_stage3_tools_and_adapters.py`. Проверь отсутствие вызова при отказе, подмену подключения, повтор, неопределённый исход и защиту результата. Для локальных измерений используй `python tests/benchmark_tools.py`. Тестовые реализации не входят в образ.

## Жизненный цикл операций и соответствие состояний

Единый слой нормализует доменные статусы в перечисление `OperationLifecycleState` (`tools/contracts.py`) без создания второй таблицы БД и с сохранением существующих SQLite-журналов (`SqliteBankOperationStore`, `InvestStore`, `DigitalStore`).

| Единое состояние | Доменные/провайдерские источники | Допустимое значение и правило перехода |
| --- | --- | --- |
| `draft`, `awaiting_confirmation` | `draft`, `pending_confirmation` | Проект сохранён с привязкой §13 `PrivacyDraftBinding`; внешний вызов с финансовым эффектом запрещён |
| `executing`, `reconciling` | `sending`, `executing`, `processing`, `reconciling` | Активное исполнение или сверка под блокировкой и fencing/nonce-проверкой |
| `pending`, `partial` | `pending`, `open`, `reserved`, `awaiting_events`, `partially_filled` | Принятая, ожидающая события или частично исполненная заявка/контракт (не тождественна полному исполнению) |
| `completed` | `completed`, `success`, `filled`, `executed`, `settled`, `closed` | Подтверждённое провайдером завершение; таймаут никогда не переводится в `completed` или `failed` без доказательства |
| `uncertain` | `uncertain`, `operation_uncertain` | Неопределённый итог после сбоя/таймаута; разрешена сверка на том же `connection_id` и `provider_id` |
| `rejected`, `cancelled`, `expired`, `failed` | `rejected`, `declined`, `cancelled`, `expired`, `failed` | Окончательный отказ, отмена, просрочка или технический сбой до внешнего списания |

## Статусы готовности и будущие интеграции

| Контур / компонент | Реализовано сейчас | Только текущая симуляция | Только тестовый контур | Будущие этапы (4–7) |
| --- | --- | --- | --- | --- |
| Общий слой (`tools/`, `adapters/base.py`, `wiring.py`, 50 `ToolSpec`) | Да | — | — | Подключение внешних провайдеров |
| Домены (`bank`, `invest`, `digital`, `analytics`) и политики §13 | Да | — | — | Расширение новыми продуктами |
| HTTP-адаптеры симуляций и `PaperTradingAdapter` | Поддержка как адаптера | Да (`Http*Client`, `simulation-api`) | — | Полное удаление на Этапе 4 |
| Независимые адаптеры с иной схемой/деньгами в копейках | — | — | Да (`tests/test_stage3_tools_and_adapters.py`) | Замена на реальных коннекторов |
| `OfficialApiProviderContract`, `McpProviderContract`, `BrowserExecutorContract` | Только `Protocol`-контракты | — | Контрактные стабы | Реальные интеграции (Т-Инвестиции MCP, банки, внешний браузер) |
| Клиентский сервер, БД пользователей, `Wallet`, `Gramine`/SGX | Не создаётся на Этапе 3 | — | — | Gramine — этап 5. Клиентские сервисы и Wallet появятся после выпуска ядра |

## Архитектурные решения этапа 3

1. Ядро явно регистрирует инструменты и замораживает каталог. Динамический импорт по запросу модели или загрузка всех схем стороннего MCP позволили бы внешнему сервису расширить полномочия ядра.
2. Состояния операций остаются в существующих журналах. `OperationLifecycleState` задаёт общее представление результата. При неопределённом происхождении старой записи нельзя переносить её на доступное подключение для повторного исполнения.
3. Протоколы внешних исполнителей отделяют браузер и управление сессиями от будущего анклава. Для аппаратного SGX потребуются отдельные проверки манифеста, аттестации и выдачи секретов.

## Измерения

Выполни `python tests/benchmark_tools.py` из корня. На Windows с Python 3.11.9 без сети и реальной модели получены следующие результаты. Каждая серия начинается с прогрева. Измерения отдельных этапов не следует складывать для оценки времени полного запроса.

| Измерение | Повторов | Медиана, мкс | p95, мкс |
| --- | ---: | ---: | ---: |
| Реестр | 500 | 0,30 | 0,30 |
| Выбор подключения | 500 | 5,00 | 5,40 |
| Проверка входа | 500 | 5,70 | 13,00 |
| Проверка политики | 500 | 33,60 | 93,00 |
| Проверка результата | 500 | 15,30 | 25,20 |
| Чтение с резервной очисткой | 500 | 2036,80 | 2932,10 |
| Чтение с активным privacy | 30 | 3364,80 | 5407,00 |
| Подготовка перевода | 100 | 3961,70 | 5811,80 |
| Обработка 50 строк выписки через privacy | 20 | 15229,05 | 19041,40 |

## Карта подготовки к удалению симуляций

- Отделить фабрики HTTP в `execution.py`, учебные реализации в `adapters/{bank,invest,digital}.py`, доменных `http.py`, `invest/trading.py` и привязки в `adapters/wiring.py`. Сохранить общие протоколы, реестры, доменные сессии, аналитику, политики, шифрование, проверки согласий и статусов. Проверить общие импорты до удаления каждого файла.
- Проверить `src/simulations`, сервисы `simulation-api`, `simulations-seeder`, `bank-worker`, `invest-worker`, `digital-worker`, каталог шаблонов, команды наполнения, скрипты выпуска и CI. Удалять тесты серверов только вместе с соответствующим кодом. Сохранить независимый адаптер, контрактные сценарии, тесты неоднозначности, повторов, privacy и автономности. Заменить тестовые импорты HTTP-клиентов и зависимые от них фикстуры.
- Проверить маршруты и псевдонимы `simulation-api.internal` в Caddy, `simulation_net`, присоединение Redis, выпуск `runtime_sim`, том `bank_certs`, поля TLS и URL трёх учебных подключений, paper-флаг, секреты ролей БД и bootstrap-токены агентов и оракула. Отдельно проверить общие сертификаты RAG и административного контура.
- В PostgreSQL выделить `bank_db`, `invest_db`, `digital_db` и роли `bank_app`, `invest_app`, `digital_app`. До удаления дерева симуляций перенести нужные общему PostgreSQL файлы `postgres-wrapper.sh`, `init_databases.sql`, `pg_hba.conf` из `src/simulations/db`. Проверить содержимое общего `postgres_data` и зависимости администрирования. Нельзя считать весь том или всю `data_net` принадлежащими симуляциям.
- Сохранить `agent_runtime_data`, `agent_runtime_jobs_key`, `agent_runtime_socket`, нужные сертификаты и штатные ключи расшифрования. Разобрать незавершённые операции, подтверждения, сохранённые снимки и связанные записи privacy до отключения возможности сверки. Перед будущей работой на VPS заново сверить расхождения его файлов с Git. Эта карта составлена по локальным исходникам.

## Матрица зарегистрированных контрактов

Источник — `build_default_tool_registry().list_tools()`. Знак ✓ означает обязательное подтверждение по спецификации. Последний столбец отражает свойства контракта. Возможность конкретного повтора дополнительно зависит от разрешений, состояния и адаптера. Поля раскрытия показывают входную политику инструмента, защита результата проверяется отдельно.

| Инструмент | Вход → выход | Действие | Права | Возможности | Поля раскрытия | Повтор |
| --- | --- | --- | --- | --- | --- | --- |
<!-- matrix -->
| analytics.bank_snapshot.v1 | AnalyticsSnapshotInput → AnalyticsBankSnapshotOutput | read | analytics:read, bank:read | supports_bank_snapshot | — | идемп. |
| analytics.digital_snapshot.v1 | AnalyticsSnapshotInput → AnalyticsDigitalSnapshotOutput | read | analytics:read, digital:read | supports_digital_snapshot | — | идемп. |
| analytics.invest_snapshot.v1 | AnalyticsSnapshotInput → AnalyticsInvestSnapshotOutput | read | analytics:read, invest:read | supports_invest_snapshot | — | идемп. |
| analytics.stored_snapshots.v1 | StoredSnapshotsInput → StoredSnapshotsOutput | read | analytics:read | supports_stored_snapshots | — | идемп. |
| bank.block_card.v1 | CardActionInput → CardActionOutput | write ✓ | bank:write | supports_card_block | card_id, account_id | сверка |
| bank.close_account.v1 | CloseAccountInput → CloseAccountOutput | write ✓ | bank:write | supports_account_close | account_id | сверка |
| bank.create_autopayment.v1 | CreateAutopaymentInput → CreateAutopaymentOutput | write ✓ | bank:write | supports_autopayments | account_id, recipient | ключ, идемп., сверка |
| bank.freeze_card.v1 | CardActionInput → CardActionOutput | write ✓ | bank:write | supports_card_freeze | card_id, account_id | сверка |
| bank.get_accounts.v1 | GetBankAccountsInput → GetBankAccountsOutput | read | bank:read | supports_accounts | — | идемп. |
| bank.get_autopayments.v1 | GetBankAutopaymentsInput → GetBankAutopaymentsOutput | read | bank:read | supports_autopayments | account_id | идемп. |
| bank.get_capabilities.v1 | GetBankCapabilitiesInput → GetBankCapabilitiesOutput | read | bank:read | — | — | идемп. |
| bank.get_cards.v1 | GetBankCardsInput → GetBankCardsOutput | read | bank:read | supports_cards | account_id | идемп. |
| bank.get_statement.v1 | GetBankStatementInput → GetBankStatementOutput | read | bank:read | supports_transactions | account_id | идемп. |
| bank.get_tariff.v1 | GetBankTariffInput → GetBankTariffOutput | read | bank:read | supports_tariff | account_id | идемп. |
| bank.issue_card.v1 | IssueCardInput → BankCardResultOutput | write ✓ | bank:write | supports_card_issue | account_id | — |
| bank.reissue_card.v1 | ReissueCardInput → BankCardResultOutput | write ✓ | bank:write | supports_card_reissue | card_id, account_id | — |
| bank.transfer.v1 | BankTransferInput → BankTransferOutput | write ✓ | bank:write | supports_transfers | from_account_id, to_account_id, destination | ключ, идемп., сверка |
| digital.cancel_smart_contract.v1 | CancelSmartContractInput → CancelSmartContractOutput | cancel ✓ | digital:write | supports_cancel_contract | contract_id, wallet_id, receiver_wallet_id | ключ, идемп., сверка |
| digital.capabilities.v1 | GetDigitalCapabilitiesInput → GetDigitalCapabilitiesOutput | read | digital:read | — | — | идемп. |
| digital.contract_status.v1 | ContractStatusInput → ContractStatusOutput | read | digital:read | supports_smart_contracts | contract_id | идемп. |
| digital.create_smart_contract.v1 | CreateSmartContractInput → CreateSmartContractOutput | write ✓ | digital:write | supports_smart_contracts | wallet_id, receiver_wallet_id | ключ, идемп., сверка |
| digital.fund.v1 | DigitalFundWithdrawInput → DigitalFundWithdrawOutput | write ✓ | digital:write | supports_fund | wallet_id, bank_account_id | ключ, идемп., сверка |
| digital.get_funding_accounts.v1 | GetDigitalFundingAccountsInput → GetFundingAccountsOutput | read | digital:read | supports_wallet | — | идемп. |
| digital.get_smart_contracts.v1 | GetSmartContractsInput → GetSmartContractsOutput | read | digital:read | supports_smart_contracts | wallet_id | идемп. |
| digital.get_transactions.v1 | GetDigitalTransactionsInput → GetDigitalTransactionsOutput | read | digital:read | supports_wallet | wallet_id | идемп. |
| digital.get_wallet.v1 | GetDigitalWalletInput → GetDigitalWalletOutput | read | digital:read | supports_wallet | — | идемп. |
| digital.lookup_wallet.v1 | LookupWalletInput → LookupWalletOutput | read | digital:read | supports_wallet | receiver_identifier | идемп. |
| digital.reconcile_contract.v1 | ReconcileContractInput → ReconcileContractOutput | reconcile | digital:read | supports_smart_contracts | contract_id, creator_wallet_id, receiver_wallet_id | идемп., сверка |
| digital.transfer.v1 | DigitalTransferInput → DigitalTransferOutput | write ✓ | digital:write | supports_transfer | wallet_id, to_wallet_id | ключ, идемп., сверка |
| digital.withdraw.v1 | DigitalFundWithdrawInput → DigitalFundWithdrawOutput | write ✓ | digital:write | supports_withdraw | wallet_id, bank_account_id | ключ, идемп., сверка |
| invest.cancel_order.v1 | CancelOrderInput → OrderOutcomeOutput | cancel ✓ | invest:write | supports_cancel_order | order_id | ключ, идемп., сверка |
| invest.capabilities.v1 | GetInvestCapabilitiesInput → GetInvestCapabilitiesOutput | read | invest:read | — | — | идемп. |
| invest.close_broker_account.v1 | CloseBrokerAccountInput → CloseBrokerAccountOutput | write ✓ | invest:write | supports_close_broker_account | broker_account_id, to_bank_account_id | ключ, идемп., сверка |
| invest.close_deposit.v1 | CloseDepositInput → CloseDepositOutput | write ✓ | invest:write | supports_close_deposit | product_id, to_bank_account_id | ключ, идемп., сверка |
| invest.close_savings.v1 | CloseSavingsInput → CloseSavingsOutput | write ✓ | invest:write | supports_close_savings | product_id, to_bank_account_id | ключ, идемп., сверка |
| invest.create_order.v1 | CreateOrderInput → OrderOutcomeOutput | write ✓ | invest:write | supports_create_order | broker_account_id | ключ, идемп., сверка |
| invest.design_strategy.v1 | DesignStrategyInput → DesignStrategyOutput | write ✓ | invest:write | supports_design_strategy | broker_account_id | — |
| invest.funding_accounts.v1 | GetInvestFundingAccountsInput → GetFundingAccountsOutput | read | invest:read | supports_funding_accounts | — | идемп. |
| invest.open_broker_account.v1 | OpenBrokerAccountInput → OpenBrokerAccountOutput | write ✓ | invest:write | supports_open_broker_account | from_bank_account_id | ключ, идемп., сверка |
| invest.open_deposit.v1 | OpenDepositInput → OpenDepositOutput | write ✓ | invest:write | supports_open_deposit | from_bank_account_id | ключ, идемп., сверка |
| invest.open_savings.v1 | OpenSavingsInput → OpenSavingsOutput | write ✓ | invest:write | supports_open_savings | from_bank_account_id | ключ, идемп., сверка |
| invest.pause_strategy.v1 | PauseStrategyInput → PauseStrategyOutput | write | invest:write | supports_pause_strategy | — | идемп. |
| invest.portfolio.v1 | GetInvestPortfolioInput → GetInvestPortfolioOutput | read | invest:read | supports_portfolio | — | идемп. |
| invest.product_terms.v1 | GetProductTermsInput → GetProductTermsOutput | read | invest:read | supports_product_terms | — | идемп. |
| invest.quote.v1 | GetQuoteInput → GetQuoteOutput | read | invest:read | supports_quote | — | идемп. |
| invest.reconcile_operation.v1 | ReconcileInvestOperationInput → ReconcileInvestOperationOutput | reconcile | invest:read | supports_reconcile_operation | product_id, broker_account_id, from_bank_account_id, to_bank_account_id | идемп., сверка |
| invest.reconcile_order.v1 | ReconcileOrderInput → ReconcileOrderOutput | reconcile | invest:read | supports_reconcile_order | order_id | идемп., сверка |
| invest.strategies.v1 | GetInvestStrategiesInput → GetInvestStrategiesOutput | read | invest:read | supports_strategies | — | идемп. |
| invest.subscribe_catalog_strategy.v1 | SubscribeCatalogStrategyInput → SubscribeCatalogStrategyOutput | write ✓ | invest:write | supports_catalog_subscription | broker_account_id | ключ, идемп., сверка |
| invest.unsubscribe_catalog_strategy.v1 | UnsubscribeCatalogStrategyInput → UnsubscribeCatalogStrategyOutput | write ✓ | invest:write | supports_catalog_subscription | broker_account_id | ключ, идемп., сверка |
