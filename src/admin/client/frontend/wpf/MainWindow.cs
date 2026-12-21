using System.Windows.Automation;


namespace FinancialAdmin;

/// <summary>Управляет сеансом, жизненным циклом локального сервиса и переходами между разделами.</summary>
public sealed partial class MainWindow : Window
{
    private enum Section { Home, Resources, Services, Network, Logs, Checks, Enclave, Catalog, Documents, Requests, Audit, Workstation }

    private Section section;
    private bool English { get; set; }
    private int SessionId { get; set; }
    private bool Authenticated { get; set; }
    private LocalApi Api { get; set; } = null!;
    private Sidecar? sidecar;
    private readonly Border warning = new();
    private bool closed;
    private CancellationTokenSource? subscription;
    private ApplicationState? snapshot;
    private string? lastRenewalWarning;

    /// <summary>Подготавливает окно к запуску сервиса и принимает внедрённый транспорт для изолированных тестов.</summary>
    internal MainWindow(LocalApi? api = null)
    {
        Title = "Finance AI   ·   Admin";
        WindowStartupLocation = WindowStartupLocation.CenterScreen;
        MinWidth = Math.Min(990, SystemParameters.WorkArea.Width);
        MinHeight = Math.Min(620, SystemParameters.WorkArea.Height);
        Width = Math.Min(1280, SystemParameters.WorkArea.Width * 0.92);
        Height = Math.Min(830, SystemParameters.WorkArea.Height * 0.9);
        StyleWindow(this);
        Loaded += async (_, _) => await StartAsync(api);
        Closed += (_, _) =>
        {
            closed = true;
            Authenticated = false;
            SessionId++;
            lastRenewalWarning = null;
            ResetQueue();
            StopSubscription();
            if (Api is not null) Api.ReachabilityChanged -= OnReachabilityChanged;
            Api?.Dispose();
            sidecar?.Dispose();
        };
    }

    /// <summary>Открывает экран только после успешной проверки связи с локальным API.</summary>
    private async Task StartAsync(LocalApi? api = null)
    {
        Content = Centered(LabelText(T("Запуск локального сервиса…", "Starting local service…"), 17, "Muted"));
        try
        {
            if (api is null)
            {
                sidecar = new Sidecar();
                api = await sidecar.ConnectAsync();
            }
            if (closed) { api.Dispose(); return; }
            if (Api is not null) Api.ReachabilityChanged -= OnReachabilityChanged;
            Api = api;
            Api.ReachabilityChanged += OnReachabilityChanged;
            var state = await Api.SnapshotAsync();
            if (closed) return;
            Subscribe(state);
            await CheckWorkstationAsync();
        }
        catch (Exception error)
        {
            if (closed) return;
            StopSubscription();
            if (Api is not null) Api.ReachabilityChanged -= OnReachabilityChanged;
            Api?.Dispose();
            sidecar?.Dispose();
            sidecar = null;
            Content = Centered(Card(Stack(
                LabelText(error is IncompatibleBackendException
                    ? T("Версии клиента и локального сервиса несовместимы", "Client and local service versions are incompatible")
                    : T("Локальный сервис недоступен", "Local service unavailable"), 20),
                LabelText(T("Проверь установку клиента и повтори запуск.", "Check the installation and try again."), 14, "Muted"),
                Btn(T("Повторить", "Retry"), () => StartAsync(), true))));
        }
    }

    /// <summary>Связывает подписку с окном независимо от выбранного раздела.</summary>
    private void Subscribe(ApplicationState state)
    {
        StopSubscription();
        subscription = new();
        ApplySnapshot(state);
        _ = Api.ObserveAsync(state, ApplySnapshot, subscription.Token);
    }

    /// <summary>Отзывает подписку до отправки выхода или освобождения транспорта.</summary>
    private void StopSubscription()
    {
        subscription?.Cancel();
        subscription?.Dispose();
        subscription = null;
        snapshot = null;
    }

    /// <summary>Отделяет состояние нового пользователя без повторной отправки команды выхода.</summary>
    private void ApplySnapshot(ApplicationState state)
    {
        if (closed) return;
        if (Authenticated && (!state.Authenticated || snapshot?.SessionId != state.SessionId
            || snapshot.InstanceId != state.InstanceId))
        {
            ClearSession();
            if (!state.Authenticated) Render();
        }
        var previousRenewal = snapshot?.Renewal;
        snapshot = state;
        if (!state.Authenticated) return;
        SessionStarted();
        ApplyRenewalState(state.Renewal, previousRenewal);
        UpdateHealth();
    }

    /// <summary>Отображает предупреждения продления сертификата и обновляет открытый диалог после продления.</summary>
    private void ApplyRenewalState(ApplicationState.RenewalInfo? renewal, ApplicationState.RenewalInfo? previous)
    {
        if (renewal?.Warning == "relogin_required")
        {
            SetWarning(T("Для продления сертификата войди снова.", "Sign in again to renew your certificate."), LogoutAsync);
            lastRenewalWarning = renewal.Warning;
        }
        else if (renewal?.Warning == "renewal_failed")
        {
            SetWarning(T("Не удалось продлить сертификат устройства.", "Device certificate renewal failed."), ShowEnrollmentAsync);
            lastRenewalWarning = renewal.Warning;
        }
        else if (lastRenewalWarning is not null)
        {
            SetWarning("");
            lastRenewalWarning = null;
        }

        if (renewal?.State == "renewed"
            && (previous?.State != "renewed" || previous?.LastSuccessAt != renewal.LastSuccessAt)
            && CertificateRenewed is { } refresh)
        {
            _ = refresh();
        }
    }

    /// <summary>Открывает сводку только после подтверждённого входа.</summary>
    private void SessionStarted()
    {
        if (closed || Authenticated) return;
        history.Clear();
        SessionId++;
        Authenticated = true;
        section = Section.Home;
        Render();
    }

    /// <summary>Возвращает пользователя на экран входа после истечения сессии.</summary>
    private void SessionEnded() => _ = LogoutAsync(true);

    /// <summary>Завершает сеанс по команде пользователя.</summary>
    private Task LogoutAsync() => LogoutAsync(false);

    /// <summary>Отделяет незавершённые операции от следующего сеанса до сброса серверных данных.</summary>
    private async Task LogoutAsync(bool expired)
    {
        if (!Authenticated) return;
        StopSubscription();
        ClearSession();
        Content = Centered(LabelText(T("Завершение сеанса…", "Signing out…"), 17, "Muted"));
        try
        {
            await Api.PostAsync("/api/local/auth/logout");
            var state = await Api.SnapshotAsync();
            if (closed) return;
            Subscribe(state);
        }
        catch (Exception)
        {
            if (closed) return;
            Api.Dispose();
            sidecar?.Dispose();
            await StartAsync();
            return;
        }
        Render();
        if (expired) SetWarning(T("Сеанс истёк. Войди снова.", "Session expired. Sign in again."));
    }

    /// <summary>Обновляет индикаторы доступности локального сервиса в потоке пользовательского интерфейса.</summary>
    private void OnReachabilityChanged(bool reachable)
    {
        if (closed) return;
        if (Dispatcher.CheckAccess()) UpdateHealth();
        else _ = Dispatcher.BeginInvoke(UpdateHealth);
    }

    /// <summary>Очищает историю, окна и очередь прошлого сеанса до применения нового снимка.</summary>
    private void ClearSession()
    {
        Authenticated = false;
        firstDiagnosis = null;
        forceHomeRefresh = false;
        history.Clear();
        SessionId++;
        foreach (var dialog in OwnedWindows.Cast<Window>().ToArray()) dialog.Close();
        lastRenewalWarning = null;
        SetWarning("");
        ResetQueue();
        ClearRequestSelection();
    }

    /// <summary>Показывает предупреждение о сеансе или продлении сертификата с действием восстановления.</summary>
    private void SetWarning(string text, Func<Task>? action = null)
    {
        warning.Visibility = text.Length == 0 ? Visibility.Collapsed : Visibility.Visible;
        warning.Child = action is null ? LabelText(text, 14, "Error") : Btn(text + "  →", action);
        warning.HorizontalAlignment = HorizontalAlignment.Center;
    }

    /// <summary>Центрирует содержимое и оставляет поля доступными на экранах небольшой высоты.</summary>
    private static ScrollViewer Centered(FrameworkElement page)
        => new()
        {
            VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
            Content = new Border
            {
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Padding = new Thickness(16), Child = page
            }
        };

    private readonly Stack<Section> history = new();
    private bool compact;

    /// <summary>Сохраняет переходы между разделами, исключая повторный выбор текущего.</summary>
    private Task NavigateAsync(Section destination)
    {
        if (section != destination) history.Push(section);
        section = destination;
        Render();
        return Task.CompletedTask;
    }

    /// <summary>Оформляет короткий статус или числовую метку.</summary>
    private static Border Badge(string text, string color = "Muted") => new()
    {
        Background = color == "Accent" ? new SolidColorBrush(Color.FromRgb(49, 64, 50)) : Ink("Surface"),
        Padding = new Thickness(9, 4, 9, 5), CornerRadius = new CornerRadius(3),
        VerticalAlignment = VerticalAlignment.Center, HorizontalAlignment = HorizontalAlignment.Left,
        Child = LabelText(text, 12, color)
    };

    /// <summary>Рисует масштабируемый знак из геометрических штрихов без внешних шрифтов.</summary>
    private static Viewbox LineArt(string path, double width, string color = "Text", double stroke = 2) => new()
    {
        Width = width, VerticalAlignment = VerticalAlignment.Center,
        Child = new System.Windows.Shapes.Path
        {
            Data = Geometry.Parse(path), Stroke = Ink(color), StrokeThickness = stroke,
            StrokeLineJoin = PenLineJoin.Round, StrokeStartLineCap = PenLineCap.Round, StrokeEndLineCap = PenLineCap.Round
        }
    };

    /// <summary>Отображает надпись Finance AI и возвращает на главную по нажатию.</summary>
    private Button Brand()
    {
        var brand = Btn("", () => NavigateAsync(Section.Home));
        brand.IsHitTestVisible = brand.Focusable = Authenticated;
        brand.HorizontalAlignment = HorizontalAlignment.Left;
        brand.Background = Brushes.Transparent;
        brand.Padding = new Thickness(3, 5, 3, 5);
        brand.Content = LineArt(
            "M2 24V2H17 M2 12H14 M22 9V24 M22 2V3 M28 24V9 M28 16Q28 9 35 9Q42 9 42 16V24 " +
            "M62 9V24 M62 16.5A7.5 7.5 0 1 0 47 16.5A7.5 7.5 0 1 0 62 16.5 " +
            "M68 24V9 M68 16Q68 9 75 9Q82 9 82 16V24 M100 9H94A7.5 7.5 0 0 0 94 24H100 " +
            "M118 24H112A7.5 7.5 0 1 1 119.5 16.5H105 M131 24L140 2H142L151 24 M135 16H147 M157 2V24", 135, "Text", 3.7);
        AutomationProperties.SetName(brand, "Finance AI");
        return brand;
    }

    /// <summary>Создаёт подписанную для экранного диктора кнопку с линейной иконкой.</summary>
    private static Button CommandButton(string label, FrameworkElement icon, Func<Task> click, bool showText = true)
    {
        var button = Btn("", click);
        AutomationProperties.SetName(button, label);
        button.ToolTip = label;
        var line = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
        line.Children.Add(new Grid { Width = 17, Height = 18, Children = { icon } });
        if (showText)
        {
            var text = LabelText(label, 13);
            text.Margin = new Thickness(7, 0, 0, 0);
            line.Children.Add(text);
        }
        button.Content = line;
        button.Padding = new Thickness(10, 8, 10, 8);
        return button;
    }

    /// <summary>Перестраивает общую навигацию и область открытого раздела.</summary>
    private void Render()
    {
        connectionText = null;
        if (warning.Parent is Panel oldPanel) oldPanel.Children.Remove(warning);
        var layout = new DockPanel();
        var language = Btn(T("EN", "RU"), () =>
        {
            if (!_signingIn) { English = !English; Render(); }
            return Task.CompletedTask;
        });
        if (!Authenticated)
        {
            var top = DashboardRow(Brand(), language);
            top.Margin = new Thickness(32, 22, 32, 0);
            DockPanel.SetDock(top, Dock.Top);
            layout.Children.Add(top);
            SetWarning("");
            layout.Children.Add(Centered(Stack(AccessPage(), warning)));
            Content = layout;
            return;
        }

        var sidebar = new Border();
        void Toggle()
        {
            compact = !compact;
            sidebar.Child = Sidebar(Toggle);
        }
        sidebar.Child = Sidebar(Toggle);
        DockPanel.SetDock(sidebar, Dock.Left);
        layout.Children.Add(sidebar);
        var panel = new DockPanel { Margin = new Thickness(32, 24, 22, 20) };
        var back = CommandButton(T("Назад", "Back"), LineArt("M10 2L4 8L10 14", 8, "Muted"), () =>
        {
            if (history.TryPop(out var previous)) { section = previous; Render(); }
            return Task.CompletedTask;
        });
        back.IsEnabled = history.Count > 0;
        var home = CommandButton(T("Домой", "Home"), LineArt("M1 9L10 1L19 9M4 7V18H8V12H12V18H16V7", 16, "Muted", 1.55),
            () => NavigateAsync(Section.Home));
        back.Height = home.Height = 36;
        var settings = Btn(T("Настройки", "Settings"), () => NavigateAsync(Section.Workstation));
        var head = DashboardRow(Row(back, home), Row(settings, language, Btn(T("Выйти", "Sign out"), LogoutAsync)));
        head.Margin = new Thickness(0, 0, 14, 28);
        DockPanel.SetDock(head, Dock.Top);
        panel.Children.Add(head);
        DockPanel.SetDock(warning, Dock.Bottom);
        panel.Children.Add(warning);
        var (title, subtitle, page) = section switch
        {
            Section.Workstation => (SectionTitle(section), T("Выбери, где обрабатывать документы перед индексацией.", "Choose where to process documents before indexing."), WorkstationPage()),
            Section.Home => (T("Обзор", "Overview"), T("Состояние системы и последние события.", "System status and recent events."), HomePage()),
            Section.Resources or Section.Services or Section.Network or Section.Logs or Section.Checks or Section.Enclave
                => (SectionTitle(section), MonitoringHint(section), MonitoringPanel(section)),
            Section.Catalog => (SectionTitle(section), T("Документы в базе и история поступления заявок на индексацию и удаление.", "Documents and the history of indexing and deletion requests."), CatalogPage()),
            Section.Documents => (SectionTitle(section), T("Добавь документы в базу знаний.", "Add files to the knowledge base."), DocumentsPage()),
            Section.Requests => (SectionTitle(section), T("Проверь обоснования и прикрепи документы перед одобрением.", "Review the requests and attach documents to approve them."), RequestsPage()),
            _ => (SectionTitle(section), T("Последние действия и проверка целостности журнала.", "Recent actions and verification of the audit chain."), AuditPage())
        };
        var heading = subtitle.Length == 0 ? Stack(LabelText(title, 32))
            : Stack(LabelText(title, 32), LabelText(subtitle, 16, "Muted"));
        heading.Margin = new Thickness(0, 0, 0, 14);
        var body = Stack(heading, page);
        body.Margin = new Thickness(0, 0, 14, 12);
        if (section == Section.Network)
        {
            body.ClipToBounds = true;
            panel.Children.Add(body);
        }
        else
        {
            panel.Children.Add(new ScrollViewer { Content = body, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        }
        layout.Children.Add(panel);
        Content = layout;
    }

    /// <summary>Переводит название рабочего раздела для навигации.</summary>
    private string SectionTitle(Section item) => item switch
    {
        Section.Workstation => T("Обработка документов", "Document processing"),
        Section.Home => T("Обзор", "Overview"),
        Section.Resources => T("Ресурсы", "Resources"),
        Section.Services => T("Контейнеры", "Containers"),
        Section.Network => T("Сети и связи", "Network map"),
        Section.Logs => T("Логи контейнеров", "Container logs"),
        Section.Checks => T("Проверки", "Checks"),
        Section.Enclave => T("Анклав", "Enclave"),
        Section.Catalog => T("База знаний", "Knowledge base"),
        Section.Documents => T("Загрузка в RAG", "Load to RAG"),
        Section.Requests => T("Заявки RAG", "RAG requests"),
        _ => T("Журнал аудита", "Audit trail")
    };

    /// <summary>Выравнивает иконки и подписи по центру строки в обоих режимах панели.</summary>
    private Border Sidebar(Action toggle)
    {
        var sidebar = new DockPanel();
        var health = HealthPanel();
        DockPanel.SetDock(health, Dock.Bottom);
        sidebar.Children.Add(health);
        var collapse = CommandButton(compact ? T("Развернуть меню", "Expand menu") : T("Свернуть меню", "Collapse menu"),
            LineArt(compact ? "M4 2L10 8L4 14" : "M10 2L4 8L10 14", 8, "Muted"),
            () => { toggle(); return Task.CompletedTask; }, false);
        collapse.Background = Brushes.Transparent;
        FrameworkElement logo = compact ? collapse : DashboardRow(Brand(), collapse);
        logo.Margin = new Thickness(0, 0, 0, 23);
        var menu = new StackPanel { Children = { logo } };
        AddItem("M1 1H8V8H1ZM12 1H19V8H12ZM1 12H8V19H1ZM12 12H19V19H12Z", Section.Home);
        Group(T("Наблюдение", "Monitoring"));
        AddItem("M1 10H5L8 2L12 18L15 10H19", Section.Resources);
        AddItem("M1 5L10 1L19 5V15L10 19L1 15ZM1 5L10 9L19 5M10 9V19", Section.Services);
        AddItem("M7 1H13V7H7ZM10 7V10M4 14V10H16V14M1 14H7V20H1ZM13 14H19V20H13Z", Section.Network);
        AddItem("M1 2H19V18H1ZM5 7L8 10L5 13M11 13H15", Section.Logs);
        AddItem("M1 5L4 8L8 2M11 6H19M1 14L4 17L8 11M11 15H19", Section.Checks);
        AddItem("M4 9H16V19H4ZM6 9V6A4 4 0 0 1 14 6V9M10 13V15", Section.Enclave);
        Group(T("Документы", "Documents"));
        AddItem("M2 2H8V18H2ZM12 3L16 2L19 17L15 18Z", Section.Catalog);
        AddItem("M10 13V1M4 7L10 1L16 7M1 12V18H19V12", Section.Documents);
        AddItem("M10 1V5M5 5H15Q18 5 18 8V15Q18 18 15 18H5Q2 18 2 15V8Q2 5 5 5M0 10V13M20 10V13M7 10V12M13 10V12M8 15H12", Section.Requests);
        Group(T("Управление", "Administration"));
        AddItem("M4 2H16V18H4ZM7 6H13M7 10H13M7 14H11", Section.Audit);
        AddAction("M10 1L18 4V9Q18 15 10 20Q2 15 2 9V4ZM6 10L9 13L14 7", T("Сертификат", "Certificate"), ShowEnrollmentAsync);
        sidebar.Children.Add(new ScrollViewer { Content = menu, VerticalScrollBarVisibility = ScrollBarVisibility.Auto });
        return new Border
        {
            Width = compact ? 68 : 226, Padding = new Thickness(12, 23, 12, 15), Child = sidebar,
            BorderBrush = Ink("Line"), BorderThickness = new Thickness(0, 0, 1, 0)
        };

        void Group(string caption)
        {
            if (!compact)
            {
                var text = LabelText(caption, 12, "Muted");
                text.Margin = new Thickness(10, 14, 0, 5);
                menu.Children.Add(text);
            }
            else menu.Children.Add(new Border { Height = 14 });
        }

        void AddItem(string path, Section item) =>
            AddAction(path, SectionTitle(item), () => NavigateAsync(item), section == item);

        void AddAction(string path, string title, Func<Task> click, bool active = false)
        {
            var button = CommandButton(title, LineArt(path, 15, active ? "Text" : "Muted", 1.55), click, !compact);
            button.Background = active ? Ink("Surface") : Brushes.Transparent;
            button.HorizontalContentAlignment = compact ? HorizontalAlignment.Center : HorizontalAlignment.Left;
            button.Height = 37;
            if (!compact && button.Content is StackPanel line && line.Children[1] is TextBlock label)
            {
                label.Foreground = Ink(active ? "Text" : "Muted");
                label.Margin = new Thickness(11, 0, 0, 0);
            }
            menu.Children.Add(button);
        }
    }
}
