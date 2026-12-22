namespace FinancialAdmin.Desktop;

/// <summary>Тексты отчётов и фильтров в выбранной локали приложения.</summary>
internal sealed class MonitoringText(bool english)
{
    public bool English => english;
    public string[] Sections { get; } = english
        ? ["Runtime and subgraphs", "Resources", "Containers", "Container logs", "Checks", "Certificates", "Enclave"]
        : ["Ядро и подграфы", "Ресурсы", "Контейнеры", "Логи контейнеров", "Проверки", "Сертификаты", "Анклав"];
    public string SystemMemory => english ? "Memory" : "Оперативная память";
    public string SinceStart => english ? "Processed since start" : "Обработано с запуска";
    public string Api(bool active) => active ? english ? "API enabled" : "API включён"
        : english ? "API disabled" : "API выключен";
    public string CheckIssues => english ? "Check issues" : "Замечания проверок";
    public string ManifestMismatch => english ? "Manifest mismatch" : "Манифест изменён";
    public string Unconfirmed => english ? "Enclave · unconfirmed" : "Анклав · нет подтверждения";
    public string UnknownManifest => english ? "Manifest · unavailable" : "Манифест · нет данных";
    public string Duration(long? seconds) => seconds is long s
        ? english ? $"{s / 86400} d {s / 3600 % 24} h {s / 60 % 60} min" : $"{s / 86400} д {s / 3600 % 24} ч {s / 60 % 60} мин"
        : "—";
    public string Mode => english ? "Process mode" : "Режим процесса";
    public string ContainerSettings => english ? "Container settings reported by Docker" : "Параметры контейнера по данным Docker";
    public string NoCheck => english ? "No health check" : "Без healthcheck";
    public string Completed => english ? "Completed successfully" : "Успешно завершено";
    public string Fault => english ? "Failed to complete" : "Ошибка завершения";
    public string Reload => english ? "Refresh" : "Обновить";
    public string Runtime => english ? "Runtime" : "Ядро";
    public string Subgraphs => english ? "Subgraphs" : "Подграфы";
    public string Cpu => english ? "Processor" : "Процессор";
    public string Traffic => english ? "Network traffic" : "Сетевой трафик";
    public string Counters => english ? "Interface counters" : "Счётчики интерфейсов";
    public string NoSamples => english ? "No samples" : "Нет замеров";
    public string ProbeTitle => english ? "Checks from the admin API" : "Проверки из административного API";
    public string[] Hints => [
        english ? "Runtime and recent activity." : "Состояние ядра и последние события.",
        english ? "Host load and traffic over recent samples." : "Загрузка хоста и трафик по последним замерам.",
        english ? "Project container states reported by Docker." : "Состояние контейнеров проекта по данным Docker.",
        LogsHint,
        english ? "Admin server connections and certificate lifetimes." : "Соединения административного сервера и сроки действия сертификатов.",
        CertificatesHint,
        english ? "Runtime mode and container restrictions." : "Режим запуска и ограничения контейнера ядра."
    ];
    public string Enrollment => english ? "Workstation certificate" : "Сертификат станции";
    public string Section => english ? "Report" : "Отчёт";
    public string AllServices => english ? "All containers" : "Все контейнеры";
    public string AllLevels => english ? "All levels" : "Все уровни";
    public string LevelInfo => english ? "Info" : "Информация";
    public string LevelWarning => english ? "Warning" : "Предупреждение";
    public string LevelError => english ? "Error" : "Ошибка";
    public string Apply => english ? "Apply" : "Применить";
    public string NoRecords => english ? "No records" : "Нет записей";
    public string Missing => english ? "Unavailable" : "Нет данных";
    public string AllNormal => english ? "All normal" : "Всё в порядке";
    public string HighLoad => english ? "High load" : "Высокая нагрузка";
    public string AllChecksPassed => english ? "All checks passed" : "Всё в порядке";
    public string IssuesDetected => english ? "Issues detected" : "Есть проблемы";
    public string Stale => english ? "Stale data" : "Данные устарели";
    public string Snapshot => english ? "Host snapshot" : "Снимок хоста";
    public string LogsHint => english
        ? "Levels and categories are estimates from keywords. Raw lines stay on the host."
        : "Уровни и категории определены приблизительно по ключевым словам. Исходные строки остаются на хосте.";
    public string ProbesHint => english
        ? "Each result applies only to the API connection tested."
        : "Каждый результат относится только к проверенному соединению API.";
    public string CertificatesHint => english
        ? "Validity dates do not verify the trust chain. Warnings start 15 days before expiry."
        : "Срок действия не подтверждает цепочку доверия. Предупреждения появляются за 15 дней до истечения.";
    public string LogsUnavailable => english ? "Logs unavailable" : "Журналы недоступны";
    public string NoText => english ? "Sanitized text unavailable" : "Безопасный текст недоступен";
    public string Matches => english ? "Matches" : "Совпадений";
    public string Restarts => english ? "Restarts" : "Перезапуски";
    public string NoNetwork => english ? "No network" : "Без сети";
    public string Running => english ? "Running" : "В работе";
    public string Faults => english ? "Faults" : "Сбои";
    public string Started => english ? "Started" : "Запуск";
    public string ActiveDialogs => english ? "Active dialogs" : "Активные диалоги";
    public string Queued => english ? "Queued" : "В очереди";
    public string Processed => english ? "Processed" : "Обработано";
    public string Errors => english ? "Errors" : "Ошибки";
    public string Average => english ? "Average duration" : "Среднее время";
    public string Manifest => english ? "Manifest matches" : "Манифест совпадает";
    public string Allowed => english ? "Allowed connections" : "Разрешённые соединения";
    public string[] Flags { get; } = english
        ? ["Read-only filesystem", "Non-privileged container", "Privilege escalation blocked", "All Linux capabilities dropped", "Explicit seccomp profile"]
        : ["Файловая система только для чтения", "Непривилегированный контейнер", "Запрещено повышение привилегий", "Сняты все полномочия Linux", "Явный профиль seccomp"];
    public string Unexpected => english ? "Unexpected TCP connections" : "Соединения TCP вне схемы";
    public string Partial => english ? "Partial TCP coverage" : "Неполные данные TCP";
    public string Absent => english ? "Runtime not found among running containers" : "Ядро не найдено среди запущенных контейнеров";
    public string Uptime => english ? "Uptime" : "Время работы";
    public string Memory => english ? "Memory" : "Память";
    public string Disk => english ? "Disk" : "Диск";
    public string Receive => english ? "Received" : "Принято";
    public string Send => english ? "Sent" : "Отправлено";
    public string Access => english ? "RAG · catalog access" : "RAG · доступ к каталогу";

    public string Flag(bool? value) => value switch
    {
        true => english ? "Yes" : "Да",
        false => english ? "No" : "Нет",
        _ => Missing
    };

    public string Status(string status) => status switch
    {
        "ok" => english ? "Confirmed" : "Подтверждено",
        "violation" => english ? "Violation" : "Нарушение",
        "valid" => english ? "Within validity period" : "Действует по сроку",
        "expiring" => english ? "Expiring soon" : "Скоро истекает",
        "expired" => english ? "Expired" : "Истёк",
        "pending" => english ? "Not yet valid" : "Ещё не действует",
        "healthy" => english ? "Healthy" : "Работает",
        "unhealthy" => english ? "Unhealthy" : "Сбой",
        _ => Missing
    };

    public string Unit(string? unit) => unit switch
    {
        "percent" => "%",
        "bytes" => english ? "B" : "Б",
        "bytes_per_second" => english ? "B/s" : "Б/с",
        "cores" => "vCPU",
        "seconds" => english ? "s" : "с",
        "milliseconds" => english ? "ms" : "мс",
        _ => unit ?? ""
    };
}
