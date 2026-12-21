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
    private Sidecar? host;
    private LocalApi? api;
    private ApplicationState? state;
    private bool busy;
    private bool selecting;
    private bool collapsed;
    private Dictionary<string, UploadSource> sources = [];
    private readonly Stack<Route> history = new();
    private bool english = LanguagePreference.Read();
    private DesktopText Text => DesktopText.For(english);

    internal bool Connected => state != null && api?.Reachable == true;
    internal bool SignedIn => state?.Authenticated == true;
    private bool Submitting => navigation.Active is RequestsViewModel { Submitting: true }
        or UploadFormViewModel { Submitting: true };
    internal bool Busy => busy || navigation.Active?.Busy == true;
    internal int? BackendProcessId => host?.ProcessId;

    public Shell()
    {
        InitializeComponent();
        SizeChanged += (_, _) => ResizeNavigation();
        UpdateLabels();
        Opened += async (_, _) => await RefreshAsync();
    }

    internal Shell(LocalApi service) : this() => api = service;

    private void ResizeNavigation()
    {
        Side.IsVisible = Bounds.Width >= 940 && !collapsed;
        Brand.IsVisible = Bounds.Width >= 840;
        Menu.IsVisible = Bounds.Width >= 940;
        Routes.IsVisible = !Side.IsVisible;
    }

    private void ToggleSide(object? sender, RoutedEventArgs e)
    {
        collapsed = !collapsed;
        ResizeNavigation();
    }

    private void GoHome(object? sender, RoutedEventArgs e) => Navigate(SignedIn ? Route.Overview : Route.Login);

    private void GoBack(object? sender, RoutedEventArgs e)
    {
        if (!Submitting && history.TryPop(out var previous)) Open(previous, remember: false);
    }

    private void UpdateLabels()
    {
        CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo(english ? "en-US" : "ru-RU");
        Language.Content = english ? "Русский" : "English";
        ThemeButton.Content = Text.Theme;
        Reload.Content = Text.Reload;
        Logout.Content = Text.Logout;
        Home.Content = Text.Home;
        Back.Content = Text.Back;
        UpdateNavigation();
        AutomationProperties.SetName(Side, Text.Section);
        AutomationProperties.SetName(Menu, Text.Sidebar);
        AutomationProperties.SetName(Routes, Text.Section);
        Status.Text = !Connected ? Text.Failed : SignedIn ? Text.Ready : Text.Connected;
        selecting = true;
        var items = ShellViewModel.Routes(SignedIn, Text);
        Side.ItemsSource = Routes.ItemsSource = items.Values.ToArray();
        Side.SelectedIndex = Routes.SelectedIndex = navigation.Current is { } route ? items.Keys.ToList().IndexOf(route) : -1;
        selecting = false;
    }

    private void RouteChanged(object? sender, SelectionChangedEventArgs args)
    {
        int index = sender == Side ? Side.SelectedIndex : Routes.SelectedIndex;
        if (selecting || index < 0 || !Connected) return;
        if (Submitting)
        {
            UpdateLabels();
            return;
        }
        Navigate(ShellViewModel.Routes(SignedIn, Text).Keys.ElementAt(index));
    }

    internal void Navigate(Route route) => Open(route);

    private void UpdateNavigation()
    {
        bool enabled = !busy && !Submitting;
        Side.IsEnabled = Home.IsEnabled = Routes.IsEnabled = enabled && Connected;
        Back.IsEnabled = enabled && Connected && history.Count > 0;
        Language.IsEnabled = Reload.IsEnabled = Logout.IsEnabled = enabled;
    }

    private void Open(Route route, Guid? revision = null, bool remember = true, bool resetSession = false)
    {
        if (Submitting && !resetSession) return;
        if (api == null || state == null || !ShellViewModel.Routes(SignedIn, Text).ContainsKey(route)) return;
        if (remember && navigation.Current is { } current && current != route) history.Push(current);
        if (Page.Content is NetworkView old) old.Clear();
        void Revision(Guid id) => Open(Route.Catalog, id);
        (Control, PageViewModel) entry = route switch
        {
            Route.Login => (new SignInView(), new SignInViewModel(english, api, LoginAsync)),
            Route.Overview => (new OverviewView(), new OverviewViewModel(english, api) { Navigate = Navigate }),
            Route.Enrollment => (new EnrollmentView(), new EnrollmentViewModel(english, api)),
            Route.Station => (new ProcessingSettingsView(), new ProcessingSettingsViewModel(english, api,
                () => Navigate(SignedIn ? Route.Overview : Route.Login))),
            Route.Uploads => (new UploadFormView(), new UploadFormViewModel(english, api)
                { OpenRevision = Revision, Sources = sources, SubmissionChanged = UpdateNavigation }),
            Route.Requests => (new RequestsView(), new RequestsViewModel(english, api)
                { OpenRevision = Revision, Sources = sources, SubmissionChanged = UpdateNavigation }),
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
        Page.Content = view;
        UpdateLabels();
        model.UpdateState(state);
        _ = revision is { } id && model is CatalogViewModel catalog ? catalog.ShowRevisionAsync(id) : model.RefreshAsync();
    }

    private (Control, PageViewModel) CreateMap(LocalApi service)
    {
        var view = new NetworkView();
        view.SetLanguage(english);
        return (view, new NetworkMapViewModel(english, service, view.UpdateReport));
    }

    private void Expire()
    {
        Disconnect();
        Status.Text = Text.Denied;
    }

    private void ChangeLanguage(object? sender, RoutedEventArgs args)
    {
        if (Submitting) return;
        english = !english;
        UpdateLabels();
        if (navigation.Current is { } route) Navigate(route);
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

    private async void LogoutClicked(object? sender, RoutedEventArgs args) =>
        await RefreshAsync("/api/local/auth/logout");

    private async Task<bool> LoginAsync(object body) =>
        await RefreshAsync("/api/local/auth/login", body) && SignedIn;

    /// <summary>Игнорирует опоздавший снимок. Данные экрана не переходят в следующий сеанс.</summary>
    private void Apply(ApplicationState next)
    {
        if (state != null && next.InstanceId == state.InstanceId && next.Sequence < state.Sequence) return;
        var reset = state?.SessionId != next.SessionId || SignedIn != next.Authenticated;
        state = next;
        Logout.IsVisible = next.Authenticated;
        if (reset)
        {
            sources = [];
            history.Clear();
            Open(SignedIn ? Route.Overview : Route.Login, remember: false, resetSession: true);
        }
        else navigation.Active?.UpdateState(next);
    }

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
            Apply(snapshot);
            if (current != api) return false;
            if (subscribe)
            {
                _ = current.ObserveAsync(snapshot, Apply, stop.Token);
                if (!SignedIn)
                {
                    try
                    {
                        var station = await current.GetAsync("/api/local/workstation");
                        if (current == api && !SignedIn && !station.GetProperty("configured").GetBoolean())
                            Navigate(Route.Station);
                    }
                    catch (Exception error) when (Unavailable(error))
                    {
                        if (current == api) Status.Text = Text.Failed;
                        return false;
                    }
                }
            }
            else if (previous != null && navigation.Active == previous) await previous.RefreshAsync();
            if (!Connected || current != api) return false;
            Status.Text = SignedIn ? Text.Ready : Text.Connected;
            return true;
        }
        catch (ApiException) when (body != null)
        {
            Status.Text = Text.Denied;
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

    private void Disconnect()
    {
        sources = [];
        history.Clear();
        Side.IsEnabled = Home.IsEnabled = Back.IsEnabled = false;
        navigation.Dispose();
        if (Page.Content is NetworkView network) network.Clear();
        Page.Content = DataContext = null;
        Logout.IsVisible = Routes.IsEnabled = false;
        if (api != null)
        {
            api.ReachabilityChanged -= ReachabilityChanged;
            api.Dispose();
        }
        api = null;
        host?.Dispose();
        host = null;
        state = null;
        UpdateNavigation();
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (Submitting && !e.IsProgrammatic) e.Cancel = true;
        base.OnClosing(e);
    }

    protected override void OnClosed(EventArgs e)
    {
        stop.Cancel();
        Disconnect();
        base.OnClosed(e);
    }
}
