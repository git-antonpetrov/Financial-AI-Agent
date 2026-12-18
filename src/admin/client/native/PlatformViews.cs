namespace FinancialAdmin;

/// <summary>Показывает результаты наблюдения Docker отдельно от активных проверок API.</summary>
public sealed partial class MainWindow
{
    /// <summary>Собирает строки одинаковой ширины с отметкой пустого результата.</summary>
    private FrameworkElement ReportRows(IEnumerable<UIElement> rows)
    {
        var entries = rows.ToArray();
        return entries.Length == 0 ? LabelText(T("Нет записей", "No records"), 14, "Muted") : Stack(entries);
    }

    /// <summary>Учитывает штатное завершение однократного выпуска сертификатов.</summary>
    private static bool ServiceFault(ContainerInfo service) =>
        service.Health == "unhealthy" || service.State != "running"
        && service is not { Service: "root-ca", State: "exited", ExitCode: 0 };

    /// <summary>Указывает состояние контейнера, включая отсутствие проверки готовности.</summary>
    private static Border StateBadge(ContainerInfo service)
    {
        var color = ServiceFault(service) ? "Error"
            : service.State == "running" && service.Health == "healthy" ? "Accent" : "Muted";
        string state = service.State == "exited" && service.ExitCode is int code ? $"exited ({code})" : service.State;
        return Badge(service.Health == "none" ? state : $"{state}  ·  {service.Health}", color);
    }

    /// <summary>Показывает все экземпляры, включая завершившиеся однократные задачи.</summary>
    private FrameworkElement ServicesView(Snapshot data)
    {
        var running = data.Services.Count(s => s.State == "running");
        return Stack(LabelText(T($"В работе   {running} / {data.Services.Length}", $"Running   {running} / {data.Services.Length}"), 17),
            ReportRows(data.Services.OrderBy(s => s.Service).Select(ServiceCard)));
    }

    /// <summary>Сопоставляет имя службы, контейнер, подсети и счётчик перезапусков.</summary>
    private Border ServiceCard(ContainerInfo service)
    {
        string networks = service.Networks.Length > 0 ? string.Join("   ·   ", service.Networks) : T("Без сети", "No network");
        string health = service is { Service: "root-ca", State: "exited" }
            ? service.ExitCode == 0 ? T("   ·   Успешно завершено", "   ·   Completed successfully")
                : T("   ·   Ошибка завершения", "   ·   Failed to complete")
            : service.Health == "none" ? T("   ·   Без healthcheck", "   ·   No health check") : "";
        return Card(Stack(
            DashboardRow(LabelText(service.Service, 16, bold: true), StateBadge(service)),
            LabelText(service.Container + "   ·   " + T("Перезапуски   ", "Restarts   ") + service.Restarts + health, 13, "Muted"),
            LabelText(networks, 13)));
    }

    /// <summary>Показывает последние события с независимыми фильтрами по уровню и службе.</summary>
    private FrameworkElement LogsView(Snapshot snapshot, string? service, string? level, Action<string?, string?> select)
    {
        var missing = snapshot.Services.Where(s => !s.LogsAvailable).Select(s => s.Service).ToArray();
        var services = snapshot.Services.Select(s => s.Service).Append(service).OfType<string>().Distinct().Order();
        var filters = new List<UIElement> { Filter(T("Все контейнеры", "All containers"), service == null, () => select(null, level)) };
        filters.AddRange(services.Select(name => Filter(name, name == service, () => select(name, level))));
        var severity = new[] { null, "info", "warning", "error" }
            .Select(s => Filter(s ?? T("Все уровни", "All levels"), s == level, () => select(service, s)));
        var rows = snapshot.Events.Where(x => (service == null || x.Service == service) && (level == null || x.Level == level))
            .OrderByDescending(x => DateTimeOffset.TryParse(x.At, out var at) ? at : DateTimeOffset.MinValue);
        var panel = Stack(Row(filters.ToArray()), Row(severity.ToArray()));
        if (missing.Length > 0) panel.Children.Add(LabelText(T("Логи недоступны   ", "Logs unavailable   ")
            + string.Join(", ", missing), 13, "Error"));
        return Stack(panel, Card(ReportRows(rows.Select(EventRow))));
    }

    /// <summary>Оформляет выбранный фильтр и сохраняет навигацию с клавиатуры.</summary>
    private static Button Filter(string text, bool selected, Action change)
    {
        var button = Btn(text, () => { change(); return Task.CompletedTask; }, selected);
        button.FontSize = 13;
        button.Padding = new Thickness(10, 5, 10, 5);
        return button;
    }

    /// <summary>Группирует дату, службу, категорию и уровень события.</summary>
    private FrameworkElement EventRow(LogEvent item)
    {
        var color = item.Level switch { "error" => "Error", "warning" => "Text", _ => "Muted" };
        var entry = new Expander
        {
            Foreground = Ink("Text"),
            Content = LabelText(item.Message ?? T("Безопасный текст недоступен", "Sanitized text unavailable"), 14),
            Header = DashboardRow(Row(LabelText(DashboardDate(item.At), 13, "Muted"), LabelText(item.Service, 14, bold: true),
            LabelText(item.Category, 14, "Muted")), Badge(item.Level, color))
        };
        return entry;
    }

    /// <summary>Отображает результаты только для проверочных соединений с их собственным временем.</summary>
    private FrameworkElement Probes(Report report) => Stack(
        LabelText(T("Проверки из административного API", "Admin API probes"), 18),
        LabelText(T("Каждый результат относится только к проверенному соединению API.",
            "Each result applies only to the API connection tested."), 13, "Muted"),
        Card(ReportRows(report.Checks.Select(check => DashboardRow(Stack(
            LabelText(check.Name == "RAG" ? T("RAG · доступ к каталогу", "RAG · catalog access") : check.Name),
            LabelText(check.CheckedAt == null ? "—" : DashboardDate(check.CheckedAt), 13, "Muted")),
            Row(LabelText(check.LatencyMs is double ms ? $"{ms:0.#} " + T("мс", "ms") : "—", 13, "Muted"),
                check.Status switch
                {
                    "ok" => Badge(T("Подтверждено", "Confirmed"), "Accent"),
                    "violation" => Badge(T("Нарушение", "Violation"), "Error"),
                    _ => Badge(T("Нет данных", "Unavailable"))
                }))))));

    /// <summary>Отделяет проверку срока действия сертификата от подтверждения соединения.</summary>
    private FrameworkElement ChecksView(Report report) => Stack(
        Probes(report),
        LabelText(T("Сертификаты", "Certificates"), 18),
        LabelText(T("Отметка срока не подтверждает цепочку доверия. Предупреждение появляется за 15 дней до окончания.",
            "Validity dates do not verify the trust chain. Warnings start 15 days before expiry."), 13, "Muted"),
        Card(ReportRows(report.Certificates.Select(CertificateRow))),
        Row(Btn(T("Сертификат станции", "Workstation certificate"), ShowEnrollmentAsync)));

    /// <summary>Различает отсутствие данных, срок в будущем и приближение окончания.</summary>
    private FrameworkElement CertificateRow(Certificate cert)
    {
        string label = cert.Status switch
        {
            "valid" => T("Действует по сроку", "Within validity period"),
            "expiring" => T("Скоро истекает", "Expiring soon"),
            "expired" => T("Истёк", "Expired"),
            "pending" => T("Ещё не действует", "Not yet valid"),
            _ => T("Нет данных", "Unknown")
        };
        return DashboardRow(LabelText(cert.Name), Row(
            LabelText(cert.ExpiresAt == null ? "—" : DashboardDate(cert.ExpiresAt), 13, "Muted"),
            Badge(label, cert.Status == "valid" ? "Accent" : "Error")));
    }

    /// <summary>Разделяет режим запуска, ограничения Docker и события рантайма.</summary>
    private FrameworkElement EnclaveView(Report report)
    {
        if (report.Snapshot is not { } data) return LabelText(T("Нет данных об изоляции", "Isolation data unavailable"));
        var runtimes = data.Services.Where(s => s.Service == "agent-runtime").ToArray();
        var flags = data.Enclave;
        var items = new List<UIElement>();
        items.AddRange(runtimes.Select(ServiceCard));
        if (flags == null) items.Add(Card(LabelText(T("Нет данных об изоляции", "Isolation data unavailable"), 15, "Muted")));
        else items.Add(Card(Stack(
            DashboardRow(LabelText(T("Режим процесса", "Process mode"), 16, bold: true),
                Badge(flags.Mode == "gramine-direct" ? "Gramine Direct" : T("Не подтверждён", "Unconfirmed"), "Text")),
            new Border { Margin = new Thickness(0, 14, 0, 2),
                Child = LabelText(T("Параметры контейнера по данным Docker", "Container settings reported by Docker"), 15, bold: true) },
            Flag(T("Файловая система только для чтения", "Read-only filesystem"), flags.ReadOnly),
            Flag(T("Непривилегированный контейнер", "Non-privileged container"), !flags.Privileged),
            Flag(T("Запрещено повышение привилегий", "Privilege escalation blocked"), flags.NoNewPrivileges),
            Flag(T("Сняты все полномочия Linux", "All Linux capabilities dropped"), flags.CapDropAll),
            Flag(T("Явный профиль seccomp", "Explicit seccomp profile"), flags.Seccomp))));
        var manifest = new List<UIElement> { DashboardRow(LabelText(T("Разрешённые соединения", "Allowed connections"), 16, bold: true),
            flags?.ManifestVerified switch
            {
                true => Badge(T("Манифест совпадает", "Manifest matches"), "Accent"),
                false => Badge(T("Манифест изменён", "Manifest mismatch"), "Error"),
                _ => Badge(T("Нет данных", "Unavailable"))
            }) };
        if (flags is { ManifestVerified: true, AllowedConnections: { } channels })
        {
            if (flags.ManifestSha256 != null) manifest.Add(LabelText("SHA-256   " + flags.ManifestSha256, 13, "Muted"));
            manifest.Add(ReportRows(channels.Select(channel => LabelText(channel))));
        }
        items.Add(Card(Stack(manifest.ToArray())));
        items.Add(LabelText(T("Последние события по ключевым словам", "Recent events by keyword"), 18));
        items.Add(Card(runtimes.Length > 0 && runtimes.All(s => s.LogsAvailable)
            ? ReportRows(data.Events.Where(e => e.Service == "agent-runtime").OrderByDescending(e => DateTimeOffset.TryParse(e.At, out var at) ? at : DateTimeOffset.MinValue).Take(10).Select(EventRow))
            : LabelText(T("Логи недоступны", "Logs unavailable"), 14, "Muted")));
        return Stack(items.ToArray());

        // Показывает наблюдаемое наличие настройки.
        FrameworkElement Flag(string title, bool active) => DashboardRow(LabelText(title),
            active ? Badge(T("Да", "Yes"), "Accent") : Badge(T("Нет", "No"), "Error"));
    }
}
