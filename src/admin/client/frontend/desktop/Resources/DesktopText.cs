namespace FinancialAdmin.Desktop;

/// <summary>Содержит ресурсы оболочки и настройки рабочего места.</summary>
internal sealed record DesktopText(bool English)
{
    private static readonly DesktopText Russian = new(false);
    private static readonly DesktopText EnglishText = new(true);
    internal static DesktopText For(bool english) => english ? EnglishText : Russian;

    public string Benchmark => English ? "Benchmark" : "Тест обработки";
    public string Rollback => English ? "Roll back" : "Откатить";
    public string Home => English ? "Home" : "Домой";
    public string Back => English ? "Back" : "Назад";
    public string Empty => English ? "No entries" : "Нет записей";
    public string Sidebar => English ? "Navigation" : "Навигация";
    public string State(string? code) => code switch
    {
        "checking" => Checking,
        "connected" => English ? "Connected" : "Связь установлена",
        "unreachable" => Unavailable,
        "mtls_rejected" => English ? "Certificate rejected" : "Сертификат отклонён",
        "enrollment_required" => English ? "Enrollment required" : "Требуется регистрация устройства",
        "session_expired" or "relogin_required" or "sign_in_required" => English ? "Sign in again" : "Выполни вход повторно",
        "stale" => Stale,
        "idle" => English ? "Waiting" : "Ожидание",
        "not_due" => English ? "Renewal not due" : "Продление пока не требуется",
        "renewed" => English ? "Renewed" : "Сертификат обновлён",
        "renewal_failed" or "failed" => English ? "Renewal failed" : "Продление не выполнено",
        _ => Unknown
    };

    public string MissingOtp => English ? "A 2FA code is required." : "Для входа нужен код 2FA.";
    public string WrongOtp => English ? "Invalid 2FA code." : "Неверный код 2FA.";
    public string ReusedOtp => English ? "Code already used. Wait 30 seconds." : "Код уже использован. Подожди 30 секунд.";
    public string AdministratorLogin => English ? "Administrator sign-in" : "Вход администратора";
    public string HidePassword => English ? "Hide password" : "Скрыть пароль";
    public string CertificateHint => English ? "Check the expiration date or request a certificate." : "Проверь срок действия или создай запрос на выпуск.";
    public string RequestHint => English ? "Send the request to the server operator and verify the SHA-256 fingerprint over trusted SSH." : "Передай запрос оператору сервера и сверь отпечаток SHA-256 через доверенный SSH.";
    public string CopyFingerprint => English ? "Copy fingerprint" : "Скопировать отпечаток";
    public string Reveal => English ? "Show password" : "Показать пароль";
    public string ConnectButton => English ? "Connect" : "Подключиться";
    public string OtpCode => English ? "2FA code" : "Код 2FA";
    public string Login => English ? "Sign in" : "Войти";
    public string Enrollment => English ? "Device certificate" : "Сертификат устройства";
    public string Station => English ? "Workstation" : "Рабочая станция";
    public string Overview => English ? "Overview" : "Обзор";
    public string Uploads => English ? "Upload" : "Загрузка";
    public string Requests => English ? "Requests" : "Заявки";
    public string Catalog => English ? "Knowledge base" : "База знаний";
    public string Audit => English ? "Audit" : "Аудит";
    public string Monitoring => English ? "Monitoring" : "Мониторинг";
    public string Network => English ? "Network map" : "Карта сети";
    public string Server => English ? "Server address" : "Адрес сервера";
    public string User => English ? "Username" : "Логин";
    public string Password => English ? "Password" : "Пароль";
    public string Pair => English ? "Set up 2FA" : "Настроить 2FA";
    public string PairHint => English ? "Scan the QR code or enter the key manually. Enter the first code to confirm." : "Отсканируй QR-код или введи ключ вручную. Для подтверждения введи первый код из приложения.";
    public string GetQr => English ? "Get QR code" : "Получить QR-код";
    public string Cancelled => English ? "Model installation cancelled." : "Установка модели отменена.";
    public string Cancel => English ? "Cancel" : "Отмена";
    public string Invalid => English ? "Check the password and 2FA code format." : "Проверь пароль и формат кода 2FA.";
    public string Denied => English ? "Sign-in failed." : "Вход не выполнен.";
    public string Logout => English ? "Sign out" : "Выйти";
    public string Reload => English ? "Refresh" : "Обновить";
    public string Theme => English ? "Theme" : "Тема";
    public string Loading => English ? "Loading…" : "Загрузка…";
    public string Failed => English ? "Operation failed. Refresh to retry." : "Операция не выполнена. Обнови раздел.";
    public string Ready => English ? "Signed in" : "Вход выполнен";
    public string Connected => English ? "Python connected" : "Python подключён";
    public string Section => English ? "Section" : "Раздел";
    public string Request => English ? "Create request" : "Создать запрос";
    public string Replace => English ? "Replace pending request" : "Заменить ожидающий запрос";
    public string InstallCert => English ? "Install PEM certificate" : "Установить сертификат PEM";
    public string Renew => English ? "Renew certificate" : "Продлить сертификат";
    public string Active => English ? "Active" : "Действует";
    public string NoCertificate => English ? "No active certificate" : "Нет действующего сертификата";
    public string Unavailable => English ? "Unavailable" : "Недоступно";
    public string Pending => English ? "Awaiting issuance" : "Ожидает выдачи";
    public string Probe => English ? "Check connection" : "Проверить соединение";
    public string Last => English ? "Last successful connection" : "Последнее успешное подключение";
    public string Unknown => English ? "No data" : "Нет данных";
    public string Checking => English ? "Checking…" : "Проверка…";
    public string Stale => English ? "Stale data" : "Данные устарели";
    public string Queue => English ? "Queue jobs" : "Задания в очереди";
    public string Local => English ? "On this computer" : "На компьютере";
    public string Remote => English ? "On server" : "На сервере";
    public string Transfer => English ? "Transfer to server" : "Передача на сервер";
    public string SaveRequest => English ? "Save request" : "Сохранить запрос";
    public string Save => English ? "Save" : "Сохранить";
    public string SaveServer => English ? "Save for all administrators" : "Сохранить для всех администраторов";
    public string Diagnose => English ? "Run diagnostics" : "Повторить диагностику";
    public string Model => English ? "Correction model" : "Модель коррекции";
    public string Recommended => English ? "Recommended" : "Рекомендуется";
    public string Install => English ? "Install" : "Установить";
    public string Repair => English ? "Repair" : "Восстановить";
    public string Remove => English ? "Remove" : "Удалить";
    public string Confirm => English ? "Confirm package removal" : "Подтвердить удаление пакета";
    public string Check => English ? "Verify" : "Проверить";
    public string Setup => English ? "First launch. Choose where to process documents and save your preferences." : "Первый запуск. Выбери место обработки и сохрани настройки.";
    public string Installed => English ? "Installed" : "Установлено";
    public string HubDownload => English
        ? "Download from Hugging Face with SHA-256 verification for each file."
        : "Загрузка с Hugging Face с проверкой SHA-256 каждого файла.";
    public string TestingPackage => English ? "Testing and verifying the package…" : "Контрольный прогон и проверка пакета…";
    public string FileRange(int min, int max) => English
        ? $"Enter a file count from {min} to {max}."
        : $"Укажи число файлов от {min} до {max}.";
    public string Saved => English ? "Saved" : "Сохранено";
    public string Verify => English ? "mTLS verification" : "Проверка mTLS";
    public string Legend => English ? "Connection shows the last Python check. Refresh stale results." : "Подключение отражает последнюю проверку Python. Устаревшее состояние требует повторной проверки.";
    public string MapName => English ? "Docker network map" : "Карта сетей Docker";
    public string MapConnections => English ? "Connections" : "Соединения";
    public string NoReport => English ? "No report available" : "Отчёт недоступен";
    public string StaleReport => English ? "Stale report" : "Устаревший отчёт";
    public string NoContainers => English ? "No containers" : "Нет контейнеров";
    public string TcpUnavailable => English ? "TCP unavailable" : "TCP недоступен";
    public string TcpPartial => English ? "Partial TCP data" : "Неполные данные TCP";
    public string MapHelp => English ? "Wheel to zoom · Drag to pan · Home to fit" : "Колесо — масштаб · Потяни для сдвига · Home — обзор";
    public string Isolated => English ? "Isolated" : "Без сети";
    public string SessionDenied => English ? "Access denied. Sign in again." : "Доступ закрыт. Выполни вход повторно.";
    public string PermissionDenied => English ? "Permission denied." : "Недостаточно прав.";
    public string RetryOperation => English ? "Operation failed. Refresh to retry." : "Операция не выполнена. Обнови раздел.";
}
