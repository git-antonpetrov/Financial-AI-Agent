using System.Globalization;
using System.IO;

namespace FinancialAdmin;

/// <summary>Связывает экраны администрирования с авторизованным сеансом локального API.</summary>
public sealed partial class MainWindow
{
    private static readonly JsonSerializerOptions DashboardJson = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true
    };

    /// <summary>Читает типизированный ответ, не подменяя ошибку пустым списком.</summary>
    private async Task<TResponse> ReadDashboardAsync<TResponse>(string path) where TResponse : class
    {
        var data = await Api.GetAsync(path);
        return data.Deserialize<TResponse>(DashboardJson) ?? throw new JsonException();
    }

    /// <summary>Отображает локализованную ошибку без тела ответа и завершает только исходный сеанс при 401.</summary>
    private async Task<bool> RunDashboardAsync(TextBlock notice, string failure, Func<Task> action)
    {
        int session = SessionId;
        notice.Foreground = Ink("Muted");
        notice.Text = T("Загрузка…", "Loading…");
        notice.Visibility = Visibility.Visible;
        try
        {
            await action();
            notice.Visibility = Visibility.Collapsed;
            return session == SessionId && Authenticated;
        }
        catch (ApiException ex) when (ex.Status == 401)
        {
            if (session == SessionId && Authenticated) SessionEnded();
            return false;
        }
        catch (Exception ex) when (ex is ApiException or HttpRequestException or IOException
            or OperationCanceledException or JsonException or InvalidOperationException)
        {
            notice.Foreground = Ink("Error");
            notice.Text = ex switch
            {
                ApiException { Status: 403 } => T("Недостаточно прав для просмотра раздела", "Access denied for this section"),
                ApiException error => $"{failure} (HTTP {error.Status})",
                _ => failure
            };
            return false;
        }
    }

    /// <summary>Прижимает дополнительные сведения или действия к правому краю строки.</summary>
    private static DockPanel DashboardRow(UIElement main, UIElement end)
    {
        var row = new DockPanel();
        DockPanel.SetDock(end, Dock.Right);
        row.Children.Add(end);
        row.Children.Add(main);
        return row;
    }

    /// <summary>Показывает время в локальном часовом поясе, считая временные метки сервера без зоны UTC.</summary>
    private string DashboardDate(string? timestamp, bool dateOnly = false)
    {
        if (!DateTimeOffset.TryParse(timestamp, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date))
            return timestamp ?? "";
        return date.LocalDateTime.ToString(dateOnly ? "d" : "G", CultureInfo.GetCultureInfo(T("ru-RU", "en-US")));
    }

    /// <summary>Описывает поля строки журнала и поддерживает оба имени хеша текущей записи.</summary>
    private sealed record AuditEntry(string Timestamp, string Actor, string Action, string Status,
        string? Resource = null, string? ActorIp = null, string? PrevHash = null,
        string? RecordHash = null, string? CurrentHash = null);

    /// <summary>Читает список событий из страницы журнала.</summary>
    private sealed record AuditPageData(AuditEntry[] Items);

    /// <summary>Поддерживает текущие и прежние названия полей результата проверки.</summary>
    private sealed record AuditResult(bool? IsValid = null, bool? Verified = null,
        long? TotalRecords = null, long? TotalEvents = null);

    /// <summary>Обновляет журнал и проверку независимо, чтобы сбой одного запроса не скрывал второй результат.</summary>
    private FrameworkElement AuditPage()
    {
        var logs = new Border();
        var verification = new Border();
        var verifyNotice = LabelText("");
        var logNotice = LabelText("");
        var controls = new Border { VerticalAlignment = VerticalAlignment.Center };
        controls.Child = Btn(T("Проверить и обновить", "Verify & refresh"), RefreshAsync);
        var page = Stack(Card(DashboardRow(Stack(verifyNotice, verification), controls)), logNotice, logs);
        page.Loaded += async (_, _) => await RefreshAsync();
        return page;

        // Сбрасывает предыдущий результат до начала проверки, чтобы не показывать устаревший статус.
        async Task RefreshAsync()
        {
            controls.IsEnabled = false;
            verification.Child = null;
            logs.Child = null;
            await Task.WhenAll(
                RunDashboardAsync(verifyNotice, T("Не удалось проверить цепочку", "Chain verification failed"), async () =>
                {
                    var result = await ReadDashboardAsync<AuditResult>("/api/local/audit/verify");
                    bool valid = result.IsValid ?? result.Verified ?? throw new JsonException();
                    string status = valid ? T("Цепочка хешей подтверждена", "Hash chain verified")
                        : T("Нарушена целостность цепочки!", "Hash chain integrity violation!");
                    var title = LabelText(status, 16, valid ? "Accent" : "Error", true);
                    verification.Child = (result.TotalRecords ?? result.TotalEvents) is long count
                        ? Stack(title, LabelText(T($"Событий: {count}", $"Events: {count}"), 13, "Muted"))
                        : title;
                }),
                RunDashboardAsync(logNotice, T("Не удалось получить журнал аудита", "Could not load audit events"), async () =>
                {
                    var result = await ReadDashboardAsync<AuditPageData>("/api/local/audit/logs?limit=50");
                    if (result.Items.Any(item => item is null)) throw new JsonException();
                    logs.Child = result.Items.Length == 0
                        ? Card(LabelText(T("Записей пока нет", "No audit events yet"), 14, "Muted"))
                        : Stack(result.Items.Select(AuditCard).ToArray());
                }));
            controls.IsEnabled = true;
        }
    }

    /// <summary>Отображает сведения о событии и переход между хешами без вывода произвольных данных журнала.</summary>
    private Border AuditCard(AuditEntry item)
    {
        string color = item.Status switch { "SUCCESS" => "Accent", "WARNING" => "Text", _ => "Error" };
        var header = DashboardRow(LabelText($"{item.Actor}   ·   {item.Action}", 15, "Text", true),
            Badge(item.Status, color));
        var metadata = new List<string> { DashboardDate(item.Timestamp) };
        if (!string.IsNullOrEmpty(item.Resource)) metadata.Add(item.Resource);
        if (!string.IsNullOrEmpty(item.ActorIp)) metadata.Add($"IP  {item.ActorIp}");
        string previous = string.IsNullOrEmpty(item.PrevHash) ? "—" : ShortHash(item.PrevHash);
        string current = ShortHash(item.RecordHash ?? item.CurrentHash ?? "—");
        var hashes = LabelText($"{previous}  →  {current}", 12, "Muted");
        hashes.FontFamily = new FontFamily("Consolas");
        return Card(Stack(header, LabelText(string.Join("    ·    ", metadata), 13, "Muted"), hashes));
    }

    /// <summary>Сокращает длинный хеш до первых шестнадцати символов.</summary>
    private static string ShortHash(string hash) => hash.Length > 16 ? hash[..16] + "…" : hash;
}
