using System.ComponentModel;
using System.Globalization;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Управляет навигацией и временем жизни единственного локального подключения.</summary>
internal sealed partial class Shell : Window
{
    private readonly CancellationTokenSource stop = new();
    private Sidecar? host;
    private LocalApi? api;
    private ApplicationState? state;
    private bool busy;
    private bool english = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "en";
    private Notice notice;
    private enum Notice { Connecting, Ready, Failed, Partial, Loading, Denied }

    internal bool Connected => state != null && api?.Reachable == true;
    internal bool SignedIn => state?.Authenticated == true;
    internal bool Busy => busy;
    internal int? BackendProcessId => host?.ProcessId;

    /// <summary>Связывает экран входа с текущим сеансом оболочки.</summary>
    public Shell()
    {
        InitializeComponent();
        Workspace.IsEnabled = false;
        Workspace.SignInAsync = SignInAsync;
        UpdateLabels();
        Opened += async (_, _) => await RefreshAsync();
    }

    /// <summary>Локализует навигацию и последнее уведомление без пересоздания экранов.</summary>
    private void UpdateLabels()
    {
        Language.Content = english ? "Русский" : "English";
        ThemeButton.Content = english ? "Theme" : "Тема";
        Reload.Content = english ? "Refresh" : "Обновить";
        Logout.Content = english ? "Sign out" : "Выйти";
        Requests.Header = english ? "Workspace" : "Рабочая область";
        Topology.Header = english ? "Network map" : "Карта сети";
        Workspace.SetLanguage(english);
        Network.SetLanguage(english);
        Notify(notice);
    }

    /// <summary>Отображает только локальные сообщения без текста исключений и данных входа.</summary>
    private void Notify(Notice next)
    {
        notice = next;
        Status.Text = next switch
        {
            Notice.Connecting => english ? "Connecting to Python…" : "Подключение к Python…",
            Notice.Loading => english ? "Loading…" : "Загрузка…",
            Notice.Denied => english ? "Sign-in failed." : "Вход не выполнен.",
            Notice.Partial => english ? "Some sections are unavailable." : "Часть разделов недоступна.",
            Notice.Failed => english ? "Operation failed. Refresh to retry." : "Операция не выполнена. Нажми «Обновить».",
            _ when SignedIn => english ? "Signed in" : "Вход выполнен",
            _ => english ? "Python connected. Sign in to continue." : "Python подключён. Выполни вход для продолжения."
        };
    }

    /// <summary>Переключает язык текущего окна.</summary>
    private void ChangeLanguage(object? sender, RoutedEventArgs args)
    {
        english = !english;
        UpdateLabels();
    }

    /// <summary>Переключает фактическую тему окна.</summary>
    private void ChangeTheme(object? sender, RoutedEventArgs args) =>
        RequestedThemeVariant = ActualThemeVariant == ThemeVariant.Dark ? ThemeVariant.Light : ThemeVariant.Dark;

    /// <summary>Поддерживает обновление с клавиатуры.</summary>
    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled || e.Key != Key.F5) return;
        e.Handled = true;
        _ = RefreshAsync();
    }

    /// <summary>Запрашивает новый снимок по действию пользователя.</summary>
    private async void RefreshClicked(object? sender, RoutedEventArgs args) => await RefreshAsync();

    /// <summary>Закрывает сеанс через локальный API.</summary>
    private async void LogoutClicked(object? sender, RoutedEventArgs args) =>
        await RefreshAsync("/api/local/auth/logout");

    /// <summary>Передаёт параметры входа только в локальный сервис.</summary>
    private async Task<bool> SignInAsync(string url, string username, string password, string otp) =>
        await RefreshAsync("/api/local/auth/login", new { server_url = url, username, password, otp_code = otp })
        && SignedIn;

    /// <summary>Отбрасывает запоздавшие события и очищает данные при смене сеанса.</summary>
    private void Apply(ApplicationState next)
    {
        if (state != null && next.InstanceId == state.InstanceId && next.Sequence < state.Sequence) return;
        if (!next.Authenticated || state?.SessionId != next.SessionId)
        {
            Pages.SelectedIndex = 0;
            Network.Clear();
        }
        state = next;
        Logout.IsVisible = Topology.IsEnabled = next.Authenticated;
        Workspace.UpdateState(next);
        if (!busy && (notice != Notice.Partial || !next.Authenticated)) Notify(Notice.Ready);
    }

    /// <summary>Определяет ожидаемые сбои подключения и нарушения формата ответа.</summary>
    private static bool Unavailable(Exception error) => error is IOException or HttpRequestException
        or OperationCanceledException or ApiException or JsonException or IncompatibleBackendException
        or Win32Exception or InvalidOperationException or KeyNotFoundException or UnauthorizedAccessException
        or PlatformNotSupportedException or FormatException;

    /// <summary>Проверяет состояние, подписывается на изменения и обновляет отчёты для текущего сеанса.</summary>
    private async Task<bool> RefreshAsync(string? action = null, object? body = null)
    {
        if (busy || stop.IsCancellationRequested) return false;
        busy = true;
        Reload.IsEnabled = Logout.IsEnabled = Workspace.IsEnabled = false;
        Notify(api == null ? Notice.Connecting : Notice.Loading);
        try
        {
            bool subscribe = api == null;
            if (api == null)
            {
                host = new Sidecar();
                api = await host.ConnectAsync();
                api.ReachabilityChanged += ReachabilityChanged;
                stop.Token.ThrowIfCancellationRequested();
            }
            var currentApi = api;
            if (action != null)
            {
                await currentApi.PostAsync(action, body, stop.Token);
                if (currentApi != api) return false;
                body = null;
            }
            var snapshot = await currentApi.SnapshotAsync(stop.Token);
            if (currentApi != api) return false;
            Apply(snapshot);
            if (subscribe) _ = currentApi.ObserveAsync(state!, Apply, stop.Token);
            bool complete = true;
            if (SignedIn)
            {
                string session = state!.SessionId;
                bool Current() => currentApi == api && SignedIn && session == state.SessionId && !stop.IsCancellationRequested;
                try
                {
                    var report = await currentApi.GetAsync("/api/local/monitoring/topology?refresh=true");
                    if (Current()) Network.UpdateReport(report);
                }
                catch (Exception error) when (Unavailable(error))
                {
                    Network.Clear();
                    complete = false;
                }
                if (Current())
                {
                    try
                    {
                        var requests = await currentApi.GetAsync("/api/local/agent-requests");
                        if (Current()) Workspace.UpdateRequests(requests);
                    }
                    catch (Exception error) when (Unavailable(error))
                    {
                        Workspace.ClearRequests();
                        complete = false;
                    }
                }
            }
            if (!Connected) throw new HttpRequestException();
            Notify(complete ? Notice.Ready : Notice.Partial);
            return true;
        }
        catch (Exception error) when (Unavailable(error))
        {
            if (api == null || !api.Reachable || state == null)
                Disconnect();
            Notify(body != null ? Notice.Denied : Notice.Failed);
            return false;
        }
        finally
        {
            busy = false;
            Workspace.IsEnabled = Connected;
            Reload.IsEnabled = Logout.IsEnabled = true;
        }
    }

    /// <summary>Убирает данные недоступного сервиса и разрешает повторный запуск по F5.</summary>
    private void ReachabilityChanged(bool reachable)
    {
        if (reachable) return;
        var failed = api;
        Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (failed == null || api != failed || failed.Reachable) return;
            Disconnect();
            Notify(Notice.Failed);
        });
    }

    /// <summary>Сбрасывает подписку и останавливает дерево дочернего процесса.</summary>
    private void Disconnect()
    {
        Workspace.IsEnabled = false;
        if (api != null)
        {
            api.ReachabilityChanged -= ReachabilityChanged;
            api.Dispose();
        }
        api = null;
        host?.Dispose();
        host = null;
        if (state != null)
            Apply(state with { Authenticated = false, Jobs = [] });
        state = null;
    }

    /// <summary>Прерывает ожидание запросов при закрытии окна.</summary>
    protected override void OnClosed(EventArgs e)
    {
        stop.Cancel();
        Disconnect();
        base.OnClosed(e);
    }
}
