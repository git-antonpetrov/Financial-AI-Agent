using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;

namespace FinancialAdmin;

/// <summary>Показывает сводку и состояние подключения, сертификата и задач.</summary>
public sealed partial class MainWindow
{
    private Border[] lamps = [];
    private TextBlock? connectionText;
    private bool forceHomeRefresh;

    /// <summary>Выводит три индикатора с доступными пояснениями в обоих режимах меню.</summary>
    private Border HealthPanel()
    {
        var bar = new UniformGrid { Rows = 1, Columns = 3 };
        lamps = Enumerable.Range(0, 3).Select(_ => new Border
        {
            Height = 5, CornerRadius = new CornerRadius(1), Margin = new Thickness(1.5, 0, 1.5, 0)
        }).ToArray();
        foreach (var lamp in lamps) bar.Children.Add(lamp);
        UpdateHealth();
        if (compact) return new Border
        {
            Child = bar, Background = Ink("Surface"), CornerRadius = new CornerRadius(4),
            Padding = new Thickness(3, 5, 3, 5)
        };
        var heading = new DockPanel();
        var info = HealthLegendButton();
        DockPanel.SetDock(info, Dock.Right);
        heading.Children.Add(info);
        heading.Children.Add(LabelText(T("Администратор", "Administrator"), 13));
        return new Border
        {
            Background = Ink("Surface"), CornerRadius = new CornerRadius(5),
            Padding = new Thickness(13, 12, 13, 12),
            Child = Stack(heading, bar)
        };
    }

    /// <summary>Объясняет порядок индикаторов при наведении или нажатии.</summary>
    private Button HealthLegendButton()
    {
        string title = T("Индикаторы слева направо", "Indicators from left to right");
        var labels = Stack(
            LabelText(title, 13, bold: true),
            LabelText(T("1. Подключение к серверу", "1. Server connection"), 13),
            LabelText(T("2. Проверка сертификата", "2. Certificate verification"), 13),
            LabelText(T("3. Активные задачи и обработка документов", "3. Active tasks and document processing"), 13));
        var tooltip = new ToolTip
        {
            Placement = PlacementMode.Top, VerticalOffset = -4,
            Background = Ink("Panel"), Foreground = Ink("Text"), BorderBrush = Ink("Line"),
            Padding = new Thickness(12, 9, 12, 10), MaxWidth = 300, Content = labels
        };
        var info = new Button
        {
            Width = 24, Height = 22, Padding = new Thickness(0), Background = Brushes.Transparent,
            Content = LineArt("M1 8A7 7 0 1 0 15 8A7 7 0 1 0 1 8 M8 7V11 M8 4.5V4.6", 15, "Muted", 1.35),
            ToolTip = tooltip
        };
        AutomationProperties.SetName(info, T("Пояснение к индикаторам", "Indicator legend"));
        AutomationProperties.SetHelpText(info, string.Join("; ", labels.Children.OfType<TextBlock>().Select(label => label.Text)));
        ToolTipService.SetShowDuration(info, 15000);
        tooltip.PlacementTarget = info;
        info.Click += (_, _) => tooltip.IsOpen = !tooltip.IsOpen;
        info.LostKeyboardFocus += CloseLegend;
        info.Loaded += (_, _) =>
        {
            AddHandler(PreviewMouseDownEvent, (MouseButtonEventHandler)CloseLegendOnOutsideClick, true);
            Deactivated += CloseLegend;
        };
        info.Unloaded += (_, _) =>
        {
            RemoveHandler(PreviewMouseDownEvent, (MouseButtonEventHandler)CloseLegendOnOutsideClick);
            Deactivated -= CloseLegend;
            tooltip.IsOpen = false;
        };
        return info;

        // Закрывает подсказку при потере фокуса или уходе со страницы.
        void CloseLegend(object? sender, EventArgs args) => tooltip.IsOpen = false;

        // Сохраняет повторное нажатие на значок и не перехватывает действие на странице.
        void CloseLegendOnOutsideClick(object sender, MouseButtonEventArgs args)
        {
            if (!tooltip.IsOpen) return;
            bool pointerClick = args.OriginalSource == Mouse.DirectlyOver;
            if (pointerClick && (info.IsMouseOver || tooltip.IsMouseOver)) return;
            if (pointerClick && PresentationSource.FromVisual(tooltip) is not null)
            {
                var cursor = tooltip.PointFromScreen(PointToScreen(args.GetPosition(this)));
                if (new Rect(tooltip.RenderSize).Contains(cursor)) return;
            }
            tooltip.IsOpen = false;
        }
    }

    /// <summary>Запускает принудительную проверку подключения через локальный сервис.</summary>
    private async Task ProbeConnectionAsync()
    {
        if (closed || !Authenticated) return;
        int session = SessionId;
        try
        {
            var result = await Api.PostAsync(LocalApi.ProbeRoute);
            if (session != SessionId || closed || !Authenticated) return;
            if (snapshot is { } current)
            {
                var previousRenewal = current.Renewal;
                var nextConnection = ApplicationState.ParseConnection(result) ?? current.Connection;
                var nextRenewal = ApplicationState.ParseRenewal(result) ?? current.Renewal;
                bool? nextVerified = result.TryGetProperty("certificate_verified", out var cert)
                    ? cert.ValueKind switch
                    {
                        JsonValueKind.True => true,
                        JsonValueKind.False => false,
                        _ => null
                    }
                    : current.MtlsVerified;
                snapshot = current with
                {
                    Connection = nextConnection,
                    Renewal = nextRenewal,
                    MtlsVerified = nextVerified
                };
                ApplyRenewalState(snapshot.Renewal, previousRenewal);
            }
        }
        catch (ApiException error) when (error.Status == 401)
        {
            if (session == SessionId && Authenticated) SessionEnded();
            return;
        }
        catch (Exception error) when (IsEnrollmentFailure(error))
        {
            // Отказ ручной проверки отражается индикатором доступности без прерывания работы окна.
        }
        if (session == SessionId && !closed) UpdateHealth();
    }

    /// <summary>Переводит код причины подключения для всплывающей подсказки.</summary>
    private string? ConnectionReasonText(string? reason) => reason switch
    {
        "network_error" => T("Ошибка сети", "Network error"),
        "mtls_rejected" => T("Сервер отклонил сертификат mTLS", "Server rejected mTLS certificate"),
        "enrollment_required" => T("Не установлен сертификат устройства", "Device certificate is missing"),
        "session_expired" => T("Сеанс администратора истёк", "Administrator session expired"),
        "wake_detected" => T("Обнаружен выход системы из сна", "System wake detected"),
        "clock_jump" => T("Обнаружен скачок системного времени", "System clock jump detected"),
        "stale_timeout" => T("Истёк срок свежести последней проверки", "Last check freshness window expired"),
        _ => null
    };

    /// <summary>Обновляет показания без пересоздания открытых форм по последнему снимку состояния.</summary>
    private void UpdateHealth()
    {
        if (lamps.Length == 0) return;
        int active = uploads.Count(u => !u.Terminal);
        bool busy = active > 0 || Api.Busy || snapshot?.Renewal?.InProgress == true;
        var conn = snapshot?.Connection;
        var (connectionColor, connection) = !Api.Reachable
            ? ("Error", T("Локальный сервис недоступен", "Local service unavailable"))
            : conn?.State switch
            {
                "connected" => ("Accent", T("Подключено", "Connected")),
                "checking" or "unknown" or null => ("Muted", T("Проверка подключения", "Checking connection")),
                "stale" => ("Muted", T("Данные устарели", "Status stale")),
                "unreachable" => ("Error", T("Нет подключения", "Disconnected")),
                "mtls_rejected" => ("Error", T("Отказ mTLS", "mTLS rejected")),
                "enrollment_required" => ("Error", T("Нужен сертификат", "Certificate required")),
                "session_expired" => ("Error", T("Сеанс истёк", "Session expired")),
                _ => ("Error", T("Нет подключения", "Disconnected"))
            };
        var tooltipLines = new List<string> { connection };
        if (Api.Reachable && conn is not null)
        {
            if (conn.LastSuccessAt is { } lastSuccess)
                tooltipLines.Add(T("Последняя успешная проверка: ", "Last successful check: ")
                    + DashboardDate(lastSuccess.ToString("O")));
            if (conn.State != "connected" && ConnectionReasonText(conn.Reason) is { } reasonText)
                tooltipLines.Add(T("Причина: ", "Reason: ") + reasonText);
        }
        string connectionTooltip = string.Join("\n", tooltipLines);
        Set(0, connectionColor, connection, connectionTooltip);
        bool? verified = Api.Reachable ? snapshot?.MtlsVerified : null;
        string certLabel = verified switch
        {
            true => T("Сертификат подтверждён", "Certificate verified"),
            false => T("Проверь сертификат", "Check the certificate"),
            _ => T("Нет данных о сертификате", "Certificate status unavailable")
        };
        Set(1, verified switch { true => "Accent", false => "Error", _ => "Muted" }, certLabel, certLabel);
        string taskLabel = busy ? T("Выполняется задача", "Working") : T("Нет активных задач", "Idle");
        Set(2, busy ? "Accent" : "Line", taskLabel, taskLabel);
        if (connectionText != null)
        {
            connectionText.Text = "●  " + connection;
            connectionText.Foreground = Ink(connectionColor);
            connectionText.ToolTip = connectionTooltip;
        }

        void Set(int index, string color, string label, string tooltip)
        {
            lamps[index].Background = Ink(color);
            lamps[index].ToolTip = tooltip;
            AutomationProperties.SetName(lamps[index], label);
        }
    }

    /// <summary>Загружает блоки независимо с учётом доступных разрешений администратора.</summary>
    private FrameworkElement HomePage()
    {
        bool refreshMonitoring = forceHomeRefresh;
        forceHomeRefresh = false;
        connectionText = LabelText("", 13);
        var tasks = new Border();
        var activities = new Border();
        var top = DashboardRow(Row(
            Btn(T("Загрузить документы", "Upload documents"), () => NavigateAsync(Section.Documents)),
            Btn(T("Открыть заявки", "Review requests"), () => NavigateAsync(Section.Requests)),
            Btn(T("Обновить", "Refresh"), async () =>
            {
                await ProbeConnectionAsync();
                if (Authenticated && !closed)
                {
                    forceHomeRefresh = true;
                    await NavigateAsync(Section.Home);
                }
            })), connectionText);
        var page = Stack(top, MonitoringPanel(Section.Home, refreshMonitoring), LabelText(SectionTitle(Section.Requests), 20), tasks,
            LabelText(T("Последние события", "Recent activity"), 20), activities);
        UpdateHealth();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        int session = SessionId;
        page.Loaded += async (_, _) => await RefreshSummary();
        timer.Tick += async (_, _) => await RefreshSummary();
        page.Unloaded += (_, _) => timer.Stop();
        return page;

        // Обновляет заявки и аудит отдельно от снимка Docker.
        async Task RefreshSummary()
        {
            timer.Stop();
            if (!page.IsLoaded || session != SessionId || !Authenticated) return;
            await Task.WhenAll(
                Load(tasks, async () =>
                {
                    var list = await ReadDashboardAsync<AgentRequest[]>("/api/local/agent-requests");
                    if (list.Any(item => item == null)) throw new JsonException();
                    var pending = list.Where(item => item.Status == "pending").ToArray();
                    tasks.Child = Rows(pending.Take(3).Select(item => DashboardRow(
                        LabelText(T(item.DocumentNameRu, item.DocumentNameEn)), Badge(AgentName(item.AgentName)))),
                        T("Среди последних 50 заявок нет ожидающих", "No pending requests in latest 50"));
                }),
                Load(activities, async () =>
                {
                    var logs = await ReadDashboardAsync<AuditPageData>("/api/local/audit/logs?limit=5");
                    if (logs.Items.Any(item => item == null)) throw new JsonException();
                    activities.Child = Rows(logs.Items.Take(5).Select(item =>
                        DashboardRow(LabelText(item.Action + "   ·   " + item.Actor),
                            LabelText(DashboardDate(item.Timestamp), 13, "Muted"))),
                        T("Событий пока нет", "No recent events"));
                }));
            if (!page.IsLoaded || session != SessionId || !Authenticated) return;
            UpdateHealth();
            timer.Start();
        }

        Border Rows(IEnumerable<DockPanel> entries, string empty)
        {
            var rows = entries.ToArray();
            return Card(rows.Length == 0 ? LabelText(empty, 14, "Muted") : Stack(rows));
        }

        async Task Load(Border area, Func<Task> action)
        {
            var message = LabelText("");
            if (!await RunDashboardAsync(message, T("Данные недоступны", "Data unavailable"), action))
                area.Child = message;
        }
    }
}
