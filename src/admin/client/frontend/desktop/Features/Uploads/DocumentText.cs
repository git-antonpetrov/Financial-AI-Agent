namespace FinancialAdmin.Desktop;

/// <summary>Содержит подписи и сообщения для работы с документами.</summary>
internal sealed class DocumentText(bool english)
{
    public string AuditTitle => english ? "Audit log" : "Журнал аудита";
    public string AuditHint => english ? "Recent actions and verification of the audit chain." : "Последние действия и проверка целостности журнала.";
    public string Events => english ? "Events" : "Событий";
    public string RequestList => english ? "Pending among the 50 latest requests." : "На рассмотрении среди последних 50 заявок.";
    public string NoPending => english ? "No pending requests in this selection" : "В этой выборке нет ожидающих заявок";
    public string Processed => english ? "Processed requests" : "Обработанные заявки";
    public string Accept => english ? "Accept" : "Принять";
    public string RequestsTitle => english ? "RAG requests" : "Заявки RAG";
    public string RequestsHint => english ? "Review the requests and attach documents before approval." : "Проверь обоснования и прикрепи документы перед одобрением.";
    public string Refresh => english ? "Refresh" : "Обновить";
    public string CatalogTitle => english ? "Knowledge base" : "База знаний";
    public string CatalogHint => english ? "Documents and the history of indexing and deletion requests." : "Документы в базе и история поступления заявок на индексацию и удаление.";
    public string UploadTitle => english ? "Upload to RAG" : "Загрузка в RAG";
    public string UploadHint => english ? "Add files to the knowledge base." : "Добавь документы в базу знаний.";
    public string UploadFilesTitle => english ? "Documents to upload" : "Документы для загрузки";
    public string GroupHint => english ? "The group only labels the local queue. The upload reason is saved with the revision on the server." : "Группа действует только в локальной очереди и не влияет на выбор коллекции RAG. Основание сохраняется на сервере вместе с редакцией.";
    public string Multiple => english ? "You can select several documents at once." : "Можно выбрать несколько документов одновременно.";
    public string AddReason => english ? "Add upload reason" : "Добавить основание для загрузки";
    public string RemoveReason => english ? "Remove reason" : "Убрать основание";
    public string NoFiles => english ? "No files in progress" : "Нет файлов в обработке";
    public string SessionFiles => english ? "Files in this session" : "Файлы этого сеанса";
    public string Group(string name) => name switch
    {
        "main" => english ? "Main" : "Основная",
        "bank" => english ? "Bank" : "Банк",
        "invest" => english ? "Investments" : "Инвестиции",
        "digital" => english ? "Digital ruble" : "Цифровой рубль",
        _ => name
    };

    private string T(string ru, string en) => english ? en : ru;

    public string DocumentStatus(string value) => value switch
    {
        "" => "",
        "published" => T("Опубликовано", "Published"),
        "unpublished" => T("Не опубликовано", "Unpublished"),
        "applicable" => T("Применяется", "Applicable"),
        "not_applicable" => T("Не применяется", "Not applicable"),
        "informational" => T("Справочный материал", "For reference"),
        "unknown" => T("Не определено", "Unknown"),
        "registered" => T("Зарегистрировано", "Registered"),
        "queued" => T("В очереди", "Queued"),
        "verification" => T("Проверка файла", "Checking file"),
        "failed" => T("Ошибка", "Failed"),
        "checking" => T("Проверка", "Checking"),
        "processing" => T("Обработка", "Processing"),
        "completed" => T("Готово", "Completed"),
        "needs_review" => T("Нужно подтверждение", "Needs review"),
        "cancelled" => T("Отменено", "Cancelled"),
        "error" => T("Ошибка", "Error"),
        "repealed" => T("Отменён", "Repealed"),
        "old_version" => T("Архив", "Archived"),
        "pending" => Pending,
        "approved" => Approved,
        "rejected" => Rejected,
        _ => value
    };

    public string StageName(string code) => code switch
    {
        "validation" => T("Проверка файла", "Checking file"),
        "pdf_validation" => T("Проверка PDF", "Checking PDF"),
        "extraction" => T("Извлечение", "Extraction"),
        "structure" => T("Структура", "Structure"),
        "ocr" => "OCR",
        "tables" => T("Таблицы", "Tables"),
        "correction" => T("Коррекция", "Correction"),
        "quality" => T("Проверка качества", "Quality check"),
        "revision" => T("Редакция", "Revision"),
        "indexing" => T("Индексация", "Indexing"),
        "publication" => T("Публикация", "Publication"),
        "Передача результата" => T(code, "Sending the result…"),
        "Передача оригинала на сервер" => T(code, "Sending the original to the server…"),
        _ => DocumentStatus(code)
    };

    public string TranslateProgress(string message) => message switch
    {
        "Приём файла" => T(message, "Receiving file"),
        "Ожидание обработки" => T(message, "Waiting for processing"),
        "Ожидание передачи" => T(message, "Waiting for transfer"),
        "Ожидание квитанции" => T(message, "Awaiting receipt"),
        "Передача на сервер" => T(message, "Sending to server"),
        "Принято сервером" => T(message, "Accepted by server"),
        "Обработка на сервере" => T(message, "Server processing"),
        "Передача завершена" => T(message, "Transfer completed"),
        "Обработка завершена" => T(message, "Processing completed"),
        "Обработчик занят" => T(message, "Processor busy"),
        "Отменено" => T(message, "Cancelled"),
        "Нужно подтверждение" => T(message, "Needs review"),
        "Ошибка обработки" => T(message, "Processing failed"),
        "Не удалось передать документ. Повторно выбери тот же файл." => T(message, "Transfer failed. Select the same file again."),
        "В очереди..." => T(message, "In queue…"),
        "В очереди" => T(message, "Queued"),
        "Проверка файла" => T(message, "Checking file"),
        "Отправка файла..." => T(message, "Sending file…"),
        "Оригинал отправлен на сервер" => T(message, "Original sent to the server"),
        "Документ передан на сервер для завершения обработки" => T(message, "Document sent to the server to finish processing"),
        "Результат локальной обработки отправлен" => T(message, "Local processing result sent"),
        "Соединение прервано" => T(message, "Connection lost"),
        "Ошибка загрузки" => T(message, "Upload failed"),
        _ => StageName(message)
    };

    public string Original => english ? "Select the original document" : "Укажи исходный документ";
    public string Choose => english ? "Choose files" : "Выбрать файлы";
    public string Agent => english ? "Collection" : "Коллекция";
    public string Reason => english ? "Upload reason" : "Основание загрузки";
    public string Comment => english ? "Operator comment" : "Комментарий оператора";
    public string ConfirmApproval => english ? "Confirm and upload to RAG" : "Подтвердить и загрузить в RAG";
    public string Upload => english ? "Upload" : "Отправить";
    public string Cancel => english ? "Cancel job" : "Отменить задание";
    public string Retry => english ? "Retry" : "Повторить";
    public string New => english ? "New upload" : "Новая загрузка";
    public string Empty => english ? "No records" : "Нет записей";
    public string Failed => english ? "Operation failed" : "Ошибка операции";
    public string Selected => english ? "Selected" : "Выбрано";
    public string Approve => english ? "Approve" : "Одобрить";
    public string Reject => english ? "Reject" : "Отклонить";
    public string Back => english ? "Back" : "Назад";
    public string Next => english ? "Next" : "Далее";
    public string Details => english ? "Revision details" : "Карточка редакции";
    public string HistoryDetails => english ? "Revision details" : "Детали ревизии";
    public string Save => english ? "Save original" : "Сохранить оригинал";
    public string Reprocess => english ? "Reprocess" : "Повторить обработку";
    public string Reindex => english ? "Reindex" : "Переиндексировать";
    public string Queued => english ? "Queued" : "Принято в очередь";
    public string Status => english ? "Status" : "Статус";
    public string Source => english ? "Source" : "Источник";
    public string Request => english ? "Request ID" : "№ заявки";
    public string Justified => english ? "Has justification" : "Есть основание";
    public string Author => english ? "Uploaded by" : "Загрузил";
    public string From => english ? "From (UTC)" : "С даты (UTC)";
    public string To => english ? "Until (UTC)" : "До даты (UTC)";
    public string Find => english ? "Search" : "Найти";
    public string Catalog => english ? "Catalog" : "Каталог";
    public string Versions => english ? "Revisions" : "Редакции";
    public string History => english ? "History" : "История";
    public string Query => english ? "Name, collection or hash" : "Имя, коллекция или хеш";
    public string Origins => english ? "Origins" : "Основания";
    public string Verify => english ? "Verify and refresh" : "Проверить и обновить";
    public string Verified => english ? "Hash chain verified" : "Цепочка хешей подтверждена";
    public string Violation => english ? "Hash chain integrity violation" : "Нарушена целостность цепочки";
    public string Truncated => english ? "Partial document" : "Показана часть документа";
    public string All => english ? "All" : "Все";
    public string No => english ? "No" : "Нет";
    public string Yes => english ? "Yes" : "Да";
    public string Manual => english ? "Manual" : "Вручную";
    public string ByAgent => english ? "Agent request" : "Заявка агента";
    public string Unknown => english ? "Unknown" : "Неизвестно";
    public string Invalid => english ? "Check parameters" : "Проверь параметры";
    public string ChooseOne => english ? "Choose file" : "Выбрать файл";
    public string Queue => english ? "Queue" : "Очередь";
    public string Sending => english ? "Interrupt transfer" : "Прервать передачу";
    public string Decision => english ? "Decision" : "Решение";
    public string Reset => english ? "Reset" : "Сбросить";
    public string Text => english ? "Text" : "Текст";
    public string Structure => english ? "Structure" : "Структура";
    public string Categories => english ? "Categories" : "Категории";
    public string References => english ? "References" : "Реквизиты";
    public string Relations => english ? "Relations" : "Связи";
    public string Quality => english ? "Quality" : "Качество";
    public string Issues => english ? "Issues" : "Замечания";
    public string Requests => english ? "Requests" : "Заявки";
    public string Date => english ? "Date" : "Дата";
    public string Document => english ? "Document" : "Документ";
    public string Publication => english ? "Publication" : "Публикация";
    public string Legal => english ? "Legal effect" : "Юридическое действие";
    public string Processing => english ? "Processing" : "Обработка";
    public string Checking => english ? "Checking" : "Проверка";
    public string Completed => english ? "Ready" : "Готово";
    public string Error => english ? "Error" : "Ошибка";
    public string Repealed => english ? "Repealed" : "Отменён";
    public string Old => english ? "Archive" : "Архив";
    public string Approved => english ? "Approved" : "Одобрено";
    public string Rejected => english ? "Rejected" : "Отклонено";
    public string Pending => english ? "Pending" : "На рассмотрении";
    public string Language => english ? "Reason language" : "Язык основания";
    public string Hint => english ? "Reason and comment are optional. Up to 500 characters each, no secrets." : "Основание и комментарий необязательны. До 500 символов в каждом поле, без секретов.";
    public string AlreadyProcessed => english ? "Request already processed" : "Заявка уже обработана";
    public string TransferCancelled => english ? "File transfer cancelled." : "Передача файлов отменена.";
    public string Server => english ? "Server" : "Сервер";
    public string AgentLabel => english ? "Agent" : "Агент";
    public string ApprovedBy => english ? "Approved by" : "Одобрил";
    public string ApprovedAt => english ? "Approved at" : "Дата одобрения";
    public string OriginReason => english ? "Reason" : "Основание";
    public string NeedsReview => english ? "Needs review" : "Нужно подтверждение";
    public string Page => english ? "Page" : "Стр.";
    public string UncertainCorrection => english ? "Uncertain correction" : "Спорная коррекция";
    public string UncertainOcr => english ? "Uncertain OCR" : "Неуверенный OCR";
    public string Recognized => english ? "Recognized" : "Распознано";
    public string Correction => english ? "Correction" : "Исправление";
    public string Confirm => english ? "Confirm" : "Подтвердить";
    public string Coverage => T("Покрытие текста по страницам", "Text coverage by page");
    public string ConfirmGaps => T("Проверь все пустые поля. При подтверждении эти области будут исключены из текста.",
        "Check all empty fields. These areas will be excluded from the text when you confirm.");

    /// <summary>Объясняет ограничение на число фрагментов в одном подтверждении.</summary>
    public string ReviewLimit(int count, int limit) => T(
        $"Найдено спорных фрагментов — {count}. Можно подтвердить до {limit}. Раздели исходный документ на части и загрузи их отдельно.",
        $"Found {count} fragments for review. You can confirm up to {limit}. Split the original document and upload each part separately.");
    public string GapHint => T("Введи текст с оригинала. Если текста нет, оставь поле пустым.",
        "Enter the text from the original. Leave the field empty if there is no text.");
    public string NoPreview => T("Фрагмент оригинала недоступен. Сверься с файлом.",
        "Preview unavailable. Check the original file.");
    public string CancelRevision => english ? "Cancel" : "Отменить";

    /// <summary>Переводит причину ручной проверки.</summary>
    public string ReviewReason(string reason) => reason switch
    {
        "correction_uncertain" => UncertainCorrection,
        "ocr_uncertain" => UncertainOcr,
        "ocr_gap" => T("Нераспознанная область", "Unrecognized area"),
        _ => reason
    };

    public string PageNumber(int? page) => page is int number ? $"{Page} {number}" : "";
}
