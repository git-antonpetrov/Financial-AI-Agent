using Avalonia;
using Avalonia.Media;
using Avalonia.Animation;
using Avalonia.Markup.Xaml.MarkupExtensions;
using System.ComponentModel;
using System.Globalization;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает активный экран с единственной подпиской локального процесса.</summary>
internal sealed partial class Shell : Window
{
    private readonly CancellationTokenSource stop = new();
    private readonly ShellViewModel navigation = new();
    private SignInView? suspendedLogin;
    private Sidecar? host;
    private LocalApi? api;
    private ApplicationState? state;
    private bool busy;
    private bool modelInstallRequired;
    private ModelInstallRequest? pendingModelInstall;
    private int section;
    private bool compact;
    private bool collapsed;
    private Dictionary<string, UploadSource> sources = [];
    private readonly Stack<(Route Route, int Section)> history = new();
    private bool english = LanguagePreference.Read();
    private DesktopText Text => DesktopText.For(english);

    internal bool Connected => state != null && api?.Reachable == true;
    internal bool SignedIn => state?.Authenticated == true;
    private bool Submitting => navigation.Active is RequestsViewModel { Submitting: true }
        or UploadFormViewModel { Submitting: true }
        or EnrollmentViewModel { Submitting: true }
        or ModelInstallViewModel { Active: true };
    internal bool Busy => busy || Submitting || navigation.Active?.Busy == true;
    internal int? BackendProcessId => host?.ProcessId;

    public Shell()
    {
        InitializeComponent();
        LayoutRoot.SizeChanged += (_, args) =>
        {
            if (args.WidthChanged) ResizeNavigation();
        };
        Main.SizeChanged += (_, args) => Grid.SetRow(Commands, args.NewSize.Width < 565 ? 1 : 0);
        UpdateLabels();
        Status.Text = Text.Loading;
        Opened += async (_, _) => await RefreshAsync();
    }

    internal Shell(LocalApi service) : this() => api = service;

    private void ResizeNavigation()
    {
        bool narrow = LayoutRoot.Bounds.Width is > 0 and < 940;
        bool changed = compact != (collapsed || narrow);
        compact = collapsed || narrow;
        Rail.IsVisible = SignedIn;
        Rail.Width = compact ? 68 : 226;
        Brand.IsVisible = AccountRow.IsVisible = !compact;
        Health.Padding = compact ? new Thickness(3, 5) : new Thickness(12);
        Welcome.IsVisible = !SignedIn;
        Settings.IsVisible = SignedIn;
        Reload.IsVisible = SignedIn || !Connected;
        ThemeButton.IsVisible = SignedIn;
        Home.IsVisible = Back.IsVisible = SignedIn || navigation.Current == Route.Enrollment;
        Main.Margin = new Thickness(narrow ? 14 : 32, 23, SignedIn ? 16 : 32, 19);
        Chevron.RenderTransform = new RotateTransform(compact ? 180 : 0);
        Menu.IsEnabled = !narrow;
        if (changed) BuildMenu();
    }

    private void OpenSettings(object? sender, RoutedEventArgs args)
    {
        if (!modelInstallRequired) Navigate(Route.Station);
    }

    private void BuildMenu()
    {
        Side.Children.Clear();
        if (!SignedIn) return;
        Add(Route.Overview, Text.Overview, "M1 1H8V8H1ZM12 1H19V8H12ZM1 12H8V19H1ZM12 12H19V19H12Z");
        Group(english ? "Monitoring" : "Наблюдение");
        Add(Route.Monitoring, english ? "Resources" : "Ресурсы", "M1 10H5L8 2L12 18L15 10H19", 1);
        Add(Route.Monitoring, english ? "Containers" : "Контейнеры", "M1 5L10 1L19 5V15L10 19L1 15ZM1 5L10 9L19 5M10 9V19", 2);
        Add(Route.Network, english ? "Networks and links" : "Сети и связи", "M7 1H13V7H7ZM10 7V10M4 14V10H16V14M1 14H7V20H1ZM13 14H19V20H13Z");
        Add(Route.Monitoring, english ? "Container logs" : "Логи контейнеров", "M1 2H19V18H1ZM5 7L8 10L5 13M11 13H15", 3);
        Add(Route.Monitoring, english ? "Checks" : "Проверки", "M1 5L4 8L8 2M11 6H19M1 14L4 17L8 11M11 15H19", 4);
        Add(Route.Monitoring, english ? "Enclave" : "Анклав", "M4 9H16V19H4ZM6 9V6A4 4 0 0 1 14 6V9M10 13V15", 6);
        Group(english ? "Documents" : "Документы");
        Add(Route.Catalog, Text.Catalog, "M2 2H8V18H2ZM12 3L16 2L19 17L15 18Z");
        Add(Route.Uploads, english ? "Upload to RAG" : "Загрузка в RAG", "M10 13V1M4 7L10 1L16 7M1 12V18H19V12");
        Add(Route.Requests, english ? "RAG requests" : "Заявки RAG", "M10 1V5M5 5H15Q18 5 18 8V15Q18 18 15 18H5Q2 18 2 15V8Q2 5 5 5M0 10V13M20 10V13M7 10V12M13 10V12M8 15H12");
        Group(english ? "Administration" : "Управление");
        Add(Route.Audit, english ? "Audit log" : "Журнал аудита", "M4 2H16V18H4ZM7 6H13M7 10H13M7 14H11");
        Add(Route.Enrollment, english ? "Certificate" : "Сертификат", "M10 1L18 4V9Q18 15 10 20Q2 15 2 9V4ZM6 10L9 13L14 7");

        void Group(string name)
        {
            var label = new TextBlock { Text = compact ? "" : name, FontSize = 12, Margin = new Thickness(10, 14, 0, 5) };
            label.Classes.Add("muted");
            Side.Children.Add(label);
        }

        void Add(Route route, string name, string path, int report = 0)
        {
            bool selected = route == navigation.Current && report == section;
            var row = new StackPanel { Orientation = Avalonia.Layout.Orientation.Horizontal, Spacing = 11 };
            var icon = new Avalonia.Controls.Shapes.Path
            {
                Data = Geometry.Parse(path), StrokeThickness = 1.25, Stretch = Stretch.Uniform,
                Width = 15, Height = 15, VerticalAlignment = Avalonia.Layout.VerticalAlignment.Center
            };
            icon.Bind(Avalonia.Controls.Shapes.Shape.StrokeProperty, new DynamicResourceExtension(selected ? "Ink" : "Muted"));
            row.Children.Add(icon);
            if (!compact)
            {
                var label = new TextBlock { Text = name, FontSize = 13 };
                if (!selected) label.Classes.Add("muted");
                row.Children.Add(label);
            }
            var button = new Button { Content = row, Height = 37, Padding = new Thickness(10, 6),
                HorizontalContentAlignment = compact ? Avalonia.Layout.HorizontalAlignment.Center : Avalonia.Layout.HorizontalAlignment.Left,
                HorizontalAlignment = Avalonia.Layout.HorizontalAlignment.Stretch };
            if (!selected) button.Classes.Add("flat");
            AutomationProperties.SetName(button, name);
            ToolTip.SetTip(button, name);
            button.Click += (_, _) => Open(route, report: report);
            Side.Children.Add(button);
        }
    }

    private void ToggleSide(object? sender, RoutedEventArgs e)
    {
        collapsed = !collapsed;
        ResizeNavigation();
    }

    private void GoHome(object? sender, RoutedEventArgs e) => Navigate(SignedIn ? Route.Overview : Route.Login);

    private void GoBack(object? sender, RoutedEventArgs e)
    {
        if (!Submitting && !modelInstallRequired && history.TryPop(out var previous)) Open(previous.Route, remember: false, report: previous.Section);
    }

    private void UpdateLabels()
    {
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(english ? "en-US" : "ru-RU");
        Language.Content = english ? "RU" : "EN";
        var reports = new MonitoringText(english);
        RuntimeReport.Content = reports.Sections[0];
        CertificateReport.Content = reports.Sections[5];
        WelcomeSettings.Header = Text.Station;
        WelcomeTheme.Header = Text.Theme;
        WelcomeRefresh.Header = Text.Reload;
        Settings.Content = english ? "Settings" : "Настройки";
        ToolTip.SetTip(ThemeButton, Text.Theme);
        ToolTip.SetTip(Reload, Text.Reload);
        AutomationProperties.SetName(ThemeButton, Text.Theme);
        AutomationProperties.SetName(Reload, Text.Reload);
        Logout.Content = Text.Logout;
        Home.Content = "⌂  " + Text.Home;
        Back.Content = "‹   " + Text.Back;
        UpdateNavigation();
        AutomationProperties.SetName(Side, Text.Section);
        AutomationProperties.SetName(Menu, Text.Sidebar);
        Status.Text = !Connected ? Text.Failed : "";
        ResizeNavigation();
        BuildMenu();
        UpdateHealth();
    }

    private void OpenRuntime(object? sender, RoutedEventArgs args) => OpenReport(0);

    private void OpenCertificates(object? sender, RoutedEventArgs args) => OpenReport(5);

    private void OpenReport(int index)
    {
        if (modelInstallRequired) return;
        Health.Flyout?.Hide();
        Open(Route.Monitoring, report: index);
    }

    /// <summary>Открывает действие для актуального предупреждения о продлении.</summary>
    private async void ResolveRenewal(object? sender, RoutedEventArgs args)
    {
        if (busy || Submitting || modelInstallRequired || !SignedIn) return;
        if (state?.Renewal?.Warning == "relogin_required") await RefreshAsync("/api/local/auth/logout");
        else if (state?.Renewal?.Warning == "renewal_failed") Navigate(Route.Enrollment);
    }

    /// <summary>Синхронизирует индикаторы и предупреждения с текущим сеансом.</summary>
    private void UpdateHealth()
    {
        RenewalNotice.Text = SignedIn ? state?.Renewal?.Warning switch
        {
            "relogin_required" => english ? "Sign in again to renew your certificate." : "Для продления сертификата войди снова.",
            "renewal_failed" => english ? "Device certificate renewal failed. Check certificate." : "Не удалось продлить сертификат устройства. Проверь сертификат.",
            _ => null
        } : null;
        RenewalWarning.IsVisible = RenewalNotice.Text != null;
        if (!SignedIn || state == null) return;
        Account.Text = state.Role is "admin" or "administrator" or null or ""
            ? english ? "Administrator" : "Администратор" : state.Role;
        bool active = state.Renewal?.InProgress == true || state.Jobs?.Any(job => job.Status is not
            ("done" or "completed" or "cancelled" or "error" or "skipped" or "unknown")) == true;
        string? connection = state.Connection?.State;
        LocalState.Bind(Border.BackgroundProperty, new DynamicResourceExtension(connection switch
        {
            "connected" => "AccentBrush", "checking" or "unknown" or "stale" or null => "Muted", _ => "FailureBrush"
        }));
        RemoteState.Bind(Border.BackgroundProperty, new DynamicResourceExtension(state.MtlsVerified switch
        {
            true => "AccentBrush", false => "FailureBrush", _ => "Muted"
        }));
        WorkState.Bind(Border.BackgroundProperty, new DynamicResourceExtension(active ? "AccentBrush" : "Outline"));
        string detail = string.Join(Environment.NewLine, Text.Legend, Text.State(connection),
            $"{Text.Last} · {state.Connection?.LastSuccessAt?.ToLocalTime().ToString("g") ?? Text.Unknown}",
            $"{Text.Verify} · {state.MtlsVerified switch { true => Text.Active, false => Text.Unavailable, _ => Text.Unknown }}",
            active ? (english ? "Working" : "Выполняется задача") : Text.State("idle"));
        HealthSummary.Text = detail;
        ToolTip.SetTip(Health, detail);
        AutomationProperties.SetName(Health, detail);
    }

    internal void Navigate(Route route) => Open(route);

    private void UpdateNavigation()
    {
        bool enabled = !busy && !Submitting;
        bool unlocked = !modelInstallRequired;
        Side.IsEnabled = Home.IsEnabled = Settings.IsEnabled = Health.IsEnabled = Brand.IsEnabled = enabled && Connected && unlocked;
        Back.IsEnabled = enabled && Connected && unlocked && history.Count > 0;
        Welcome.IsEnabled = Logout.IsEnabled = enabled && unlocked;
        Language.IsEnabled = Reload.IsEnabled = enabled;
    }

    /// <summary>Переключает страницу и сохраняет форму входа только на время проверки сертификата.</summary>
    private void Open(Route route, Guid? revision = null, bool remember = true, bool resetSession = false, int report = 0,
        JsonElement? station = null, ModelInstallRequest? requiredInstall = null, ModelInstallOutcome? preservedOutcome = null)
    {
        if (Submitting && !resetSession) return;
        if (resetSession)
        {
            modelInstallRequired = requiredInstall != null;
            pendingModelInstall = requiredInstall;
        }
        if (modelInstallRequired && !resetSession && route is not (Route.ModelInstall or Route.Station)) return;
        if (route == Route.ModelInstall && pendingModelInstall == null) return;
        if (resetSession && Page.Content is SignInView input) input.ClearFields();
        if (api == null || state == null || !ShellViewModel.Routes(SignedIn, Text).ContainsKey(route)) return;
        if (!resetSession && route == Route.Enrollment && Page.Content is SignInView login)
            suspendedLogin = login;
        else if (resetSession || route is not (Route.Enrollment or Route.Login))
            ClearSuspendedLogin();
        if (remember && navigation.Current is { } current && (current != route || section != report)) history.Push((current, section));
        section = report;
        if (Page.Content is NetworkView old) old.Clear();
        void Revision(Guid id) => Open(Route.Catalog, id);
        (Control, PageViewModel) entry = route switch
        {
            Route.Login => (Page.Content as SignInView ?? suspendedLogin ?? new SignInView { OpenEnrollment = () => Navigate(Route.Enrollment) }, new SignInViewModel(english, api, LoginAsync)),
            Route.Overview => (new OverviewView(), new OverviewViewModel(english, api) { Navigate = Navigate, OpenReport = index => Open(Route.Monitoring, report: index) }),
            Route.Enrollment => (new EnrollmentView
                { Cancelled = ReturnFromEnrollment }, new EnrollmentViewModel(english, api)
                { Installed = CertificateInstalled, SubmissionChanged = UpdateNavigation }),
            Route.Station => (new ProcessingSettingsView(), new ProcessingSettingsViewModel(english, api,
                CompleteStationSetup, StartModelInstall, CompleteStationSetup, deferBlocked: modelInstallRequired)),
            Route.ModelInstall => CreateModelInstall(api, preservedOutcome),
            Route.Uploads => (new UploadFormView(), new UploadFormViewModel(english, api)
                { OpenRevision = Revision, OpenCatalog = () => Navigate(Route.Catalog), Sources = sources, SubmissionChanged = UpdateNavigation }),
            Route.Requests => (new RequestsView(), new RequestsViewModel(english, api)
                { OpenRevision = Revision, OpenQueue = () => Navigate(Route.Uploads), Sources = sources, SubmissionChanged = UpdateNavigation }),
            Route.Catalog => (new CatalogView(), new CatalogViewModel(english, api)
                { OpenRevision = Revision, OpenRequests = () => Navigate(Route.Requests) }),
            Route.Audit => (new AuditView(), new AuditViewModel(english, api)),
            Route.Monitoring => (new MonitoringView(), new MonitoringViewModel(english, api) { OpenEnrollment = () => Navigate(Route.Enrollment) }),
            Route.Network => CreateMap(api),
            _ => throw new ArgumentOutOfRangeException(nameof(route))
        };
        var (view, model) = entry;
        navigation.Select(route, model);
        if (SignedIn) model.Expired += Expire;
        view.DataContext = DataContext = model;
        if (view is MonitoringView monitor)
        {
            monitor.SelectSection(section);
            monitor.SectionChanged += index =>
            {
                if (navigation.Active != model) return;
                section = index;
                BuildMenu();
            };
        }
        if (route == Route.Login) suspendedLogin = null;
        Page.Content = view;
        Animate(view);
        PageNotice.IsVisible = model is not (RequestsViewModel or EnrollmentViewModel or SignInViewModel or ModelInstallViewModel);
        UpdateLabels();
        model.UpdateState(state);
        _ = model switch
        {
            ProcessingSettingsViewModel settings when station is { } data => settings.LoadInitialAsync(data),
            CatalogViewModel catalog when revision is { } id => catalog.ShowRevisionAsync(id),
            _ => model.RefreshAsync()
        };
    }

    /// <summary>Создаёт экран установки модели, сохраняя прежний исход при переключении языка.</summary>
    private (Control, PageViewModel) CreateModelInstall(LocalApi service, ModelInstallOutcome? preservedOutcome)
    {
        var model = new ModelInstallViewModel(english, service, pendingModelInstall!, CompleteModelInstall, ReturnToDiagnostics)
        {
            SubmissionChanged = UpdateNavigation,
            AutoStart = preservedOutcome == null
        };
        if (preservedOutcome is { } outcome) model.RestoreOutcome(outcome);
        return (new ModelInstallView(), model);
    }

    private (Control, PageViewModel) CreateMap(LocalApi service)
    {
        var view = new NetworkView();
        view.SetLanguage(english);
        return (view, new NetworkMapViewModel(english, service, view.UpdateReport));
    }

    /// <summary>Смягчает появление страницы без задержки ввода и наложения предыдущей формы.</summary>
    internal static void Animate(Control view)
    {
        var fade = new Animation
        {
            Duration = TimeSpan.FromMilliseconds(155),
            Children =
            {
                new KeyFrame { Cue = new Cue(0), Setters = { new Setter(OpacityProperty, 0.25) } },
                new KeyFrame { Cue = new Cue(1), Setters = { new Setter(OpacityProperty, 1.0) } }
            }
        };
        _ = fade.RunAsync(view);
    }

    /// <summary>Открывает обязательный экран загрузки и установки выбранной локальной модели.</summary>
    private void StartModelInstall(ModelInstallRequest request)
    {
        modelInstallRequired = true;
        pendingModelInstall = request;
        history.Clear();
        Open(Route.ModelInstall, remember: false);
    }

    /// <summary>Снимает блокировку установки и переводит пользователя на следующий экран после настройки станции.</summary>
    private void CompleteStationSetup()
    {
        modelInstallRequired = false;
        pendingModelInstall = null;
        history.Clear();
        Open(SignedIn ? Route.Overview : Route.Login, remember: false);
    }

    /// <summary>Завершает обязательную установку локальной модели и переводит пользователя дальше.</summary>
    private void CompleteModelInstall() => CompleteStationSetup();

    /// <summary>Возвращает пользователя с экрана установки на диагностику без снятия блокировки перехода дальше.</summary>
    private void ReturnToDiagnostics()
    {
        history.Clear();
        Open(Route.Station, remember: false);
    }

    /// <summary>Возвращает пользователя на экран, откуда он открыл проверку сертификата.</summary>
    private void ReturnFromEnrollment()
    {
        if (Submitting) return;
        if (history.TryPop(out var previous)) Open(previous.Route, remember: false, report: previous.Section);
        else Open(SignedIn ? Route.Overview : Route.Login, remember: false);
    }

    /// <summary>Очищает данные входа при завершении проверки без возврата к прежней форме.</summary>
    private void ClearSuspendedLogin()
    {
        suspendedLogin?.ClearFields();
        suspendedLogin = null;
    }

    /// <summary>Обновляет форму после установки сертификата и удаляет старые данные входа.</summary>
    private void CertificateInstalled()
    {
        if (SignedIn) return;
        history.Clear();
        Open(Route.Login, remember: false, resetSession: true);
        Status.Text = english ? "Certificate installed. Please sign in again." : "Сертификат установлен. Войди снова.";
    }

    private void Expire()
    {
        Disconnect();
        Status.Text = Text.Denied;
    }

    private void ChangeLanguage(object? sender, RoutedEventArgs args)
    {
        if (Submitting) return;
        ModelInstallOutcome? preservedOutcome = navigation.Active is ModelInstallViewModel install && !install.Active
            ? install.Outcome
            : null;
        english = !english;
        UpdateLabels();
        if (navigation.Current is { } route) Open(route, report: section, preservedOutcome: preservedOutcome);
        if (!LanguagePreference.Save(english)) Status.Text = Text.Failed;
    }

    private void ChangeTheme(object? sender, RoutedEventArgs args) =>
        RequestedThemeVariant = ActualThemeVariant == ThemeVariant.Dark ? ThemeVariant.Light : ThemeVariant.Dark;

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled || e.Key != Key.F5) return;
        e.Handled = true;
        _ = RefreshAsync();
    }

    private async void RefreshClicked(object? sender, RoutedEventArgs args) => await RefreshAsync();

    private async void LogoutClicked(object? sender, RoutedEventArgs args)
    {
        if (modelInstallRequired) return;
        await RefreshAsync("/api/local/auth/logout");
    }

    private async Task<bool> LoginAsync(object body) =>
        await RefreshAsync("/api/local/auth/login", body) && SignedIn;

    /// <summary>Игнорирует опоздавший снимок. Данные экрана не переходят в следующий сеанс.</summary>
    private void Apply(ApplicationState next) => Apply(next, null, null);

    /// <summary>Открывает начальный маршрут после получения настроек рабочей станции.</summary>
    private void Apply(ApplicationState next, JsonElement? station, ModelInstallRequest? requiredInstall = null)
    {
        if (state != null && next.InstanceId == state.InstanceId && next.Sequence < state.Sequence) return;
        var reset = state == null || state.SessionId != next.SessionId || SignedIn != next.Authenticated;
        var previousRenewal = state?.Renewal;
        state = next;
        Logout.IsVisible = next.Authenticated;
        if (reset)
        {
            Health.Flyout?.Hide();
            HealthSummary.Text = Account.Text = "";
            sources = [];
            history.Clear();
            var initial = requiredInstall != null
                ? Route.ModelInstall
                : SignedIn ? Route.Overview : station == null ? Route.Login : Route.Station;
            Open(initial, remember: false, resetSession: true, station: station, requiredInstall: requiredInstall);
        }
        else
        {
            navigation.Active?.UpdateState(next);
            if (navigation.Active is EnrollmentViewModel enrollment && next.Renewal is { State: "renewed" } renewed
                && (previousRenewal?.State != "renewed" || previousRenewal.LastSuccessAt != renewed.LastSuccessAt))
                _ = enrollment.RefreshAsync();
        }
        UpdateHealth();
    }

    /// <summary>Проверяет настройку станции до создания первой формы входа и запуска подписки.</summary>
    private async Task<bool> RefreshAsync(string? action = null, object? body = null)
    {
        if (busy || Submitting || stop.IsCancellationRequested) return false;
        busy = true;
        UpdateNavigation();
        Status.Text = Text.Loading;
        try
        {
            bool subscribe = state == null;
            if (api == null)
            {
                host = new Sidecar();
                api = await host.ConnectAsync();
                stop.Token.ThrowIfCancellationRequested();
            }
            var current = api;
            if (subscribe) current.ReachabilityChanged += ReachabilityChanged;
            if (action != null)
            {
                var response = await current.PostAsync(action, body, stop.Token);
                if (current != api || body != null && response.GetProperty("status").GetString() != "ok") return false;
                body = null;
            }
            var snapshot = await current.SnapshotAsync(stop.Token);
            if (current != api) return false;
            var previous = navigation.Active;
            JsonElement? initial = null;
            ModelInstallRequest? requiredInstall = null;
            if (subscribe)
            {
                var station = await current.GetAsync("/api/local/workstation");
                if (current != api) return false;
                requiredInstall = ReadRequiredInstall(station);
                if (requiredInstall == null && !snapshot.Authenticated && !station.GetProperty("configured").GetBoolean())
                    initial = station;
            }
            Apply(snapshot, initial, requiredInstall);
            if (current != api) return false;
            if (subscribe) _ = current.ObserveAsync(snapshot, Apply, stop.Token);
            else if (previous != null && navigation.Active == previous) await previous.RefreshAsync();
            if (!Connected || current != api) return false;
            Status.Text = "";
            return true;
        }
        catch (ApiException) when (body != null)
        {
            Status.Text = "";
            throw;
        }
        catch (Exception error) when (Unavailable(error))
        {
            if (api == null || !api.Reachable || state == null || action?.EndsWith("/logout") == true)
                Disconnect();
            Status.Text = body != null ? Text.Denied : Text.Failed;
            return false;
        }
        finally
        {
            busy = false;
            UpdateNavigation();
        }
    }

    private static bool Unavailable(Exception error) => error is IOException or HttpRequestException
        or OperationCanceledException or ApiException or JsonException or IncompatibleBackendException
        or Win32Exception or InvalidOperationException or KeyNotFoundException or UnauthorizedAccessException
        or PlatformNotSupportedException or FormatException;

    private void ReachabilityChanged(bool reachable)
    {
        if (reachable) return;
        var failed = api;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (failed == null || api != failed || failed.Reachable) return;
            Disconnect();
            Status.Text = Text.Failed;
        });
    }

    /// <summary>Завершает сеанс и очищает сохранённые поля при потере связи.</summary>
    private void Disconnect()
    {
        modelInstallRequired = false;
        pendingModelInstall = null;
        ClearSuspendedLogin();
        sources = [];
        history.Clear();
        Side.IsEnabled = Home.IsEnabled = Back.IsEnabled = false;
        navigation.Dispose();
        if (Page.Content is NetworkView network) network.Clear();
        Page.Content = DataContext = null;
        Logout.IsVisible = false;
        if (api != null)
        {
            api.ReachabilityChanged -= ReachabilityChanged;
            api.Dispose();
        }
        api = null;
        host?.Dispose();
        host = null;
        state = null;
        UpdateHealth();
        Health.Flyout?.Hide();
        HealthSummary.Text = Account.Text = "";
        ResizeNavigation();
        Side.Children.Clear();
        UpdateNavigation();
    }

    /// <summary>Определяет необходимость обязательной установки модели по сохранённой конфигурации станции.</summary>
    private static ModelInstallRequest? ReadRequiredInstall(JsonElement station)
    {
        if (station.ValueKind != JsonValueKind.Object) return null;
        if (!station.TryGetProperty("configured", out var configured) || configured.ValueKind != JsonValueKind.True)
            return null;
        if (!station.TryGetProperty("effective_location", out var location) || location.GetString() != "local")
            return null;
        string? modelId = station.TryGetProperty("effective_model", out var modelProp) ? modelProp.GetString() : null;
        if (string.IsNullOrWhiteSpace(modelId)) return null;
        if (ModelInstallViewModel.IsModelInstalled(station, modelId)) return null;

        string? modelName = null;
        if (station.TryGetProperty("models", out var list) && list.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in list.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object
                    && item.TryGetProperty("id", out var id)
                    && id.GetString() == modelId)
                {
                    modelName = item.TryGetProperty("name", out var nameProp) ? nameProp.GetString() : null;
                    break;
                }
            }
        }
        int limit = ReadLimitValue(station, "local");
        int transferLimit = ReadLimitValue(station, "transfer");
        string title = ProcessingSettingsViewModel.FormatShortModelName(modelId, modelName);
        return new ModelInstallRequest(modelId, title.Length > 0 ? title : modelId, limit, transferLimit);
    }

    /// <summary>Читает сохранённое значение лимита станции с безопасным значением по умолчанию.</summary>
    private static int ReadLimitValue(JsonElement station, string key)
    {
        if (station.TryGetProperty("limits", out var limits)
            && limits.ValueKind == JsonValueKind.Object
            && limits.TryGetProperty(key, out var item)
            && item.ValueKind == JsonValueKind.Object
            && item.TryGetProperty("value", out var value)
            && value.TryGetInt32(out int count) && count > 0)
            return count;
        return 1;
    }

    /// <summary>Определяет, разрешено ли закрытие окна при текущей активной операции.</summary>
    internal bool CanClose(bool isProgrammatic) => !Submitting || isProgrammatic;

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (!CanClose(e.IsProgrammatic)) e.Cancel = true;
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        stop.Cancel();
        Disconnect();
        base.OnClosed(e);
    }
}
