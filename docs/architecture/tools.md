# Финансовые инструменты рантайма

Новые инструменты подключаются через [подписанные каталоги API, Browser и MCP](connectors.md). Для них Supervisor использует маршрут `external`, `DynamicRuntime` и `ExternalGateway`. Встроенные контракты ниже описывают операции доменных модулей. Наличие контракта в коде не предоставляет доступ к поставщику.

## Граница исполнения

[Внутренний API](runtime-api.md) проверяет подписанный запрос. Обработчик задания передаёт владельца в общий для сервиса и CLI модуль `execution.py`. Supervisor выбирает ветку, доменный код валидирует намерение и хранит состояние операции. Владелец задаётся доверенным контекстом. Модель не назначает владельца, права или транспорт.

Внутренние доменные модули используют следующий путь внутри `src/agent_runtime`.

1. Банковская, инвестиционная или цифровая сессия либо аналитический источник формирует запрос к известному инструменту.
2. `tools/registry.py` разрешает идентификатор по замороженному каталогу. В `tools/contracts.py` определены версии, модели входа и результата, эффект, правила раскрытия и повторов. Денежные поля используют точные представления.
3. `tools/policies.py` и `tools/connections.py` проверяют владельца, права, состояние подключения, ограничения и требуемые возможности. Полномочия определяют, кому разрешено действие. Capabilities описывают, что поддерживает конкретное подключение. Нужны обе проверки.
4. `tools/executor.py` передаёт адаптеру проверенные поля и контекст вызова. Восстановление псевдонимов ограничено разрешёнными полями и областью [privacy](../security/privacy.md). Согласие на раскрытие, подтверждение действия и авторизация у провайдера имеют разное назначение.
5. Адаптер переводит результат во внутреннюю схему. Исполнитель проверяет ответ, применяет политику защиты данных и возвращает `ToolExecutionResult`. Граф использует нормализованные данные. Внешний текст остаётся недоверенным, включая комментарии к операциям. Доступ к LLM проходит через проверку исходящих данных.
6. `ToolAuditRecord` связывает вызов с идентификатором корреляции, результатом проверок, подключением, длительностью и статусом. Признак `external_called` отмечает передачу управления адаптеру. Факт зачисления или исполнения заявки устанавливается отдельно по результату провайдера.

Инструмент обозначает операцию, например `bank.get_statement.v1`. Провайдер представляет источник услуги. Подключение связывает конкретный доступ к провайдеру с владельцем и доменом. Адаптер переводит схему данных и статусы, а транспорт доставляет запрос. Реестры подключений и адаптеров создаются в процессе. При неоднозначности требуется явно разрешённый выбор. Переключение провайдера при повторе финансового действия запрещено.

## Режимы запуска

Доступ к внешним инструментам отключён при пустом `AGENT_RUNTIME_CONNECTOR_KEY`. Для публикации и отзыва подписанного снимка см. [протокол коннекторов](connectors.md). Вызов без разрешённого источника не подтверждает выполнение операции и не даёт основания подставлять вымышленные данные. Для отключения пользовательского поиска отзови объявления `knowledge` в подписанном каталоге.

Старые переменные учебных подключений больше не настраивают исполнителей. При переходе проверь [хранилища и незавершённые операции](storage.md).

## Подтверждение и сбои

При подготовке домен фиксирует существенные параметры, владельца, подключение, срок и хэш проекта. Подтверждение относится к этому проекту. При возобновлении проверяются сохранённые параметры и действующие ограничения. Изменение условий требует нового проекта. В инвестициях принятие заявки и исполнение сделки различаются. У цифрового рубля доступность каталога и контрактов зависит от провайдера.

Повтор подписанного запроса, повтор задания и повтор операции у провайдера имеют разные идентификаторы и гарантии. Состояние домена и подтверждений хранится вместе с другими таблицами в `runtime_db`. После возможной отправки потеря ответа требует сверки. Запись об отправке не даёт права повторить списание. При отсутствии безопасной сверки исход остаётся неопределённым. Банк перед повторной отправкой перепроверяет согласие. Для инвестиционной операции с истёкшим или использованным согласием разрешено только чтение квитанции при наличии такой возможности.

Коды в `tools/errors.py` различают отсутствие подключения, отключение, временный отказ, неоднозначность, неподдерживаемую операцию, отказ в доступе, необходимость авторизации, подтверждения или согласия, конфликт повтора, таймаут и неопределённый исход. Проверяй код, состояние и данные результата. Успешная доставка ответа сама по себе не подтверждает финансовый эффект.

## Жизненный цикл операций и соответствие состояний

Единый слой нормализует доменные статусы в перечисление `OperationLifecycleState` (`tools/contracts.py`) без создания второй таблицы БД и с сохранением существующих журналов PostgreSQL (`PostgresBankOperationStore`, `InvestStore`, `DigitalStore`).

| Единое состояние | Доменные/провайдерские источники | Допустимое значение и правило перехода |
| --- | --- | --- |
| `draft`, `awaiting_confirmation` | `draft`, `pending_confirmation` | Проект сохранён с криптографической привязкой `PrivacyDraftBinding`; внешний вызов с финансовым эффектом запрещён |
| `executing`, `reconciling` | `sending`, `executing`, `processing`, `reconciling` | Активное исполнение или сверка под блокировкой и fencing/nonce-проверкой |
| `pending`, `partial` | `pending`, `open`, `reserved`, `awaiting_events`, `partially_filled` | Принятая, ожидающая события или частично исполненная заявка/контракт (не тождественна полному исполнению) |
| `completed` | `completed`, `success`, `filled`, `executed`, `settled`, `closed` | Подтверждённое провайдером завершение; таймаут никогда не переводится в `completed` или `failed` без доказательства |
| `uncertain` | `uncertain`, `operation_uncertain` | Неопределённый итог после сбоя/таймаута; разрешена сверка на том же `connection_id` и `provider_id` |
| `rejected`, `cancelled`, `expired`, `failed` | `rejected`, `declined`, `cancelled`, `expired`, `failed` | Окончательный отказ, отмена, просрочка или технический сбой до внешнего списания |

## Границы подключения

Новый поставщик реализует драйвер вне рантайма. Его права ограничены подписанным каталогом, локальной политикой и подтверждением пользователя. Удаление драйвера не означает завершение ранее отправленной операции. После смены отпечатка сверяй неопределённый исход у исходного поставщика, избегая повторной отправки через другой канал.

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
