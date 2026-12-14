using System.Windows.Automation;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Threading;

namespace FinancialAdmin;

/// <summary>Показывает сводку и состояние подключения, сертификата и задач.</summary>
public sealed partial class MainWindow
{
    private readonly DispatcherTimer healthTimer = new() { Interval = TimeSpan.FromSeconds(1) };
    private DateTime nextCheck;
    private bool? connected;
    private bool? certificateOk;
    private Border[] lamps = [];
    private TextBlock? workCount;
    private TextBlock? connectionText;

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
        var heading = new DockPanel { LastChildFill = !compact };
        var info = HealthLegendButton();
        DockPanel.SetDock(info, Dock.Right);
        heading.Children.Add(info);
        if (!compact) heading.Children.Add(LabelText(T("Администратор", "Administrator"), 13));
        return new Border
        {
            Background = Ink("Surface"), CornerRadius = new CornerRadius(5),
            Padding = new Thickness(compact ? 3 : 13, 12, compact ? 3 : 13, 12),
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

    /// <summary>Проверяет действующее удостоверение и сеанс через локальный сервис.</summary>
    private async void RefreshHealth(object? sender, EventArgs args)
    {
        if (closed || !Authenticated) return;
        UpdateHealth();
        if (DateTime.UtcNow < nextCheck) return;
        int session = SessionId;
        nextCheck = DateTime.MaxValue;
        try
        {
            var result = await Api.GetAsync(LocalApi.HealthRoute);
            if (session != SessionId) return;
            connected = result.GetProperty("authenticated").GetBoolean() && result.GetProperty("connected").GetBoolean();
            certificateOk = result.GetProperty("certificate_verified").ValueKind switch
            {
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => null
            };
        }
        catch (Exception error) when (IsEnrollmentFailure(error))
        {
            if (session != SessionId) return;
            connected = false;
            certificateOk = null;
        }
        if (session != SessionId) return;
        nextCheck = DateTime.UtcNow.AddSeconds(30);
        UpdateHealth();
    }

    /// <summary>Обновляет показания без пересоздания открытых форм.</summary>
    private void UpdateHealth()
    {
        if (lamps.Length == 0) return;
        int active = uploads.Count(u => u.Status is "processing" or "pending");
        bool busy = active > 0 || Api.Busy;
        bool online = connected == true && Api.Reachable;
        string connection = connected == null ? T("Проверка подключения", "Checking connection")
            : online ? T("Подключено", "Connected") : T("Нет подключения", "Disconnected");
        string connectionColor = connected == null ? "Muted" : online ? "Accent" : "Error";
        Set(0, connectionColor, connection);
        bool? verified = online || certificateOk == false ? certificateOk : null;
        Set(1, verified switch { true => "Accent", false => "Error", _ => "Muted" }, verified switch
        {
            true => T("Сертификат подтверждён", "Certificate verified"),
            false => T("Проверь сертификат", "Check the certificate"),
            _ => T("Нет данных о сертификате", "Certificate status unavailable")
        });
        Set(2, busy ? "Accent" : "Line", busy ? T("Выполняется задача", "Working") : T("Нет активных задач", "Idle"));
        if (workCount != null) workCount.Text = active.ToString();
        if (connectionText != null)
        {
            connectionText.Text = "●  " + connection;
            connectionText.Foreground = Ink(connectionColor);
        }

        void Set(int index, string color, string label)
        {
            lamps[index].Background = Ink(color);
            lamps[index].ToolTip = label;
            AutomationProperties.SetName(lamps[index], label);
        }
    }

    /// <summary>Загружает блоки независимо с учётом доступных разрешений администратора.</summary>
    private FrameworkElement HomePage()
    {
        var agents = LabelText("…", 30);
        var requests = LabelText("…", 30);
        workCount = LabelText("…", 30);
        connectionText = LabelText("", 13);
        var stats = new UniformGrid { Rows = 1, Columns = 3, Margin = new Thickness(-8, 6, -8, 4) };
        Metric(T("Активные агенты в реестре", "Active registered agents"), agents);
        Metric(T("Заявки в ожидании из 50 последних", "Pending requests in latest 50"), requests);
        Metric(T("Документы в работе за сеанс", "Documents in progress this session"), workCount);
        var tasks = new Border();
        var activities = new Border();
        var top = DashboardRow(Row(
            Btn(T("Загрузить документы", "Upload documents"), () => NavigateAsync(Section.Documents)),
            Btn(T("Открыть заявки", "Review requests"), () => NavigateAsync(Section.Requests)),
            Btn(T("Обновить", "Refresh"), () =>
            {
                if (nextCheck != DateTime.MaxValue) nextCheck = DateTime.MinValue;
                RefreshHealth(null, EventArgs.Empty);
                return NavigateAsync(Section.Home);
            })), connectionText);
        var page = Stack(top, stats, MonitoringPanel(Section.Home), LabelText(T("Заявки агентов", "Agent requests"), 20), tasks,
            LabelText(T("Последние события", "Recent activity"), 20), activities);
        UpdateHealth();
        var timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(30) };
        int session = SessionId;
        page.Loaded += async (_, _) => await RefreshSummary();
        timer.Tick += async (_, _) => await RefreshSummary();
        page.Unloaded += (_, _) => timer.Stop();
        return page;

        // Обновляет реестр, заявки и аудит отдельно от снимка Docker.
        async Task RefreshSummary()
        {
            timer.Stop();
            if (!page.IsLoaded || session != SessionId || !Authenticated) return;
            await Task.WhenAll(
                Load(agents, null, async () =>
                {
                    var list = await ReadDashboardAsync<AgentInfo[]>("/api/local/agents");
                    if (list.Any(item => item == null)) throw new JsonException();
                    agents.Text = list.Count(item => item.Status == "active").ToString();
                }),
                Load(requests, tasks, async () =>
                {
                    var list = await ReadDashboardAsync<AgentRequest[]>("/api/local/agent-requests");
                    if (list.Any(item => item == null)) throw new JsonException();
                    var pending = list.Where(item => item.Status == "pending").ToArray();
                    requests.Text = pending.Length.ToString();
                    tasks.Child = Rows(pending.Take(3).Select(item => DashboardRow(
                        LabelText(T(item.DocumentNameRu, item.DocumentNameEn)), Badge(AgentName(item.AgentName)))),
                        T("Среди последних 50 заявок нет ожидающих", "No pending requests in latest 50"));
                }),
                Load(null, activities, async () =>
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

        void Metric(string name, TextBlock value)
        {
            var card = Card(Stack(LabelText(name, 14, "Muted"), value));
            card.Margin = new Thickness(8, 0, 8, 0);
            stats.Children.Add(card);
        }

        Border Rows(IEnumerable<DockPanel> entries, string empty)
        {
            var rows = entries.ToArray();
            return Card(rows.Length == 0 ? LabelText(empty, 14, "Muted") : Stack(rows));
        }

        async Task Load(TextBlock? number, Border? area, Func<Task> action)
        {
            var message = LabelText("");
            if (number != null)
            {
                number.Text = "…";
                number.ToolTip = null;
            }
            if (area != null) area.Child = message;
            if (!await RunDashboardAsync(message, T("Данные недоступны", "Data unavailable"), action)
                && number != null)
            {
                number.Text = "—";
                number.ToolTip = message.Text;
            }
        }
    }
}
