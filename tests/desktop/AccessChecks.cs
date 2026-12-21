using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;
using System.Net;
using System.Text.Json;
using System.Net.Http.Json;

namespace FinancialAdmin.Desktop;

/// <summary>Проверяет настройки профиля и операции до входа через изолированный транспорт.</summary>
internal static class AccessChecks
{
    internal static void Run()
    {
        foreach (bool english in new[] { true, false })
            if (!LanguagePreference.Save(english) || LanguagePreference.Read() != english)
                throw new InvalidOperationException("Language not restored");
        using var handler = new AccessHandler();
        using var api = new LocalApi(12456, "test", () => true, handler);
        int attempts = 0;
        using var login = new SignInViewModel(false, api, _ => Task.FromResult(++attempts > 0));
        login.LoginAsync("test", "12345").GetAwaiter().GetResult();
        if (attempts != 0 || login.Message != login.Text.Invalid) throw new InvalidOperationException("OTP validation");
        void Pair() => login.PairAsync("test").GetAwaiter().GetResult();
        Pair();
        Pair();
        if (!login.Pairing.Visible || handler.Pairs != 1) throw new InvalidOperationException("Duplicate pairing");
        login.Pairing.Clear();
        Pair();
        if (!login.Pairing.Visible || handler.Pairs != 2) throw new InvalidOperationException("Pairing retry");
        login.Dispose();
        if (login.Pairing.Key != null || login.Pairing.Qr != null) throw new InvalidOperationException("Pairing retained");

        using var enrollment = new EnrollmentViewModel(true, api);
        enrollment.RefreshAsync().GetAwaiter().GetResult();
        enrollment.RequestAsync().GetAwaiter().GetResult();
        enrollment.RequestAsync().GetAwaiter().GetResult();
        if (!enrollment.HasPending || handler.Requests != 1) throw new InvalidOperationException("CSR lost");
        void Install(string? id, int length) => enrollment.InstallAsync(id, () =>
            Task.FromResult<Stream>(new MemoryStream(new byte[length]))).GetAwaiter().GetResult();
        Install("other", 100);
        Install(enrollment.Id, 32769);
        if (handler.Installs != 0) throw new InvalidOperationException("Invalid certificate accepted");
        Install(enrollment.Id, 100);
        if (handler.Installs != 1) throw new InvalidOperationException("Missing install");
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var check = CheckNavigationAsync();
        _ = check.ContinueWith(_ => stop.Cancel(), TaskScheduler.Default);
        Dispatcher.UIThread.MainLoop(stop.Token);
        if (!check.IsCompleted) throw new TimeoutException();
        check.GetAwaiter().GetResult();
        Console.WriteLine("Access, language and batch navigation OK");
    }

    private static async Task CheckNavigationAsync()
    {
        await CheckBatchAsync(true);
        await CheckBatchAsync(false);
        await CheckCancellationAndLoginAsync();
    }

    private static async Task CheckBatchAsync(bool expire)
    {
        using var handler = new ShellHandler();
        var shell = new Shell(new LocalApi(12456, "test", () => true, handler));
        string file = Path.GetTempFileName();
        try
        {
            shell.Show();
            while (shell.Busy) await Task.Delay(5);
            if (shell.DataContext is not OverviewViewModel overview || overview.Queue != $"{overview.Text.Queue} · 1")
                throw new InvalidOperationException("Finished jobs in queue");
            shell.Navigate(Route.Requests);
            while (shell.Busy) await Task.Delay(5);
            var requests = (RequestsViewModel)shell.DataContext!;
            foreach (var row in requests.Rows)
            {
                row.Chosen = true;
                row.SetFile(file);
            }
            var decision = requests.DecideAsync(true);
            await handler.First.Task;
            try
            {
                shell.Navigate(Route.Uploads);
                foreach (var name in new[] { "Back", "Home", "Language", "Logout" })
                {
                    var button = shell.FindControl<Button>(name)!;
                    if (button.IsEnabled) throw new InvalidOperationException(name);
                    button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                }
                if (expire)
                {
                    handler.Expire.TrySetResult();
                    await decision;
                    if (shell.SignedIn || shell.DataContext is not SignInViewModel || handler.Uploads != 1)
                        throw new InvalidOperationException("Expired batch was not stopped");
                    return;
                }
                if (shell.DataContext != requests || requests.Token.IsCancellationRequested)
                    throw new InvalidOperationException("Navigation cancelled an approved upload");
            }
            finally { handler.Resume.TrySetResult(); }
            await decision;
            if (handler.Uploads != 2 || requests.Sources.Count != 2)
                throw new InvalidOperationException("Approved uploads lost");
            handler.Deny = true;
            shell.Navigate(Route.Overview);
            while (shell.Busy) await Task.Delay(5);
            if (shell.SignedIn || shell.DataContext != null || shell.FindControl<ContentControl>("Page")!.Content != null)
                throw new InvalidOperationException("Nested report did not revoke access");
        }
        finally
        {
            shell.Close();
            File.Delete(file);
        }

    }

    private static async Task CheckCancellationAndLoginAsync()
    {
        using var stationApi = new LocalApi(12456, "test", () => true, new ShellHandler());
        using var station = new ProcessingSettingsViewModel(false, stationApi, () => { });
        await station.RefreshAsync();
        var install = station.SubmitAsync("install");
        if (!station.CanCancel) throw new InvalidOperationException("Missing cancellation");
        await station.CancelAsync();
        await install;
        if (station.Message != station.Text.Cancelled) throw new InvalidOperationException("Cancellation lost");

        var loginWindow = new Shell(new LocalApi(12456, "test", () => true, new ShellHandler { Authenticated = false }));
        try
        {
            loginWindow.Show();
            while (loginWindow.Busy) await Task.Delay(5);
            var login = (SignInViewModel)loginWindow.DataContext!;
            foreach (string expected in new[] { login.Text.MissingOtp, login.Text.WrongOtp, login.Text.ReusedOtp, login.Text.Denied })
            {
                await login.LoginAsync("test", "123456");
                if (login.Message != expected) throw new InvalidOperationException("Unsafe or missing OTP hint");
            }
        }
        finally { loginWindow.Close(); }
    }

    /// <summary>Проверяет фиксированный адрес сервера и логин в запросе входа.</summary>
    private static void CheckDestination(HttpRequestMessage request)
    {
        var data = JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
        if (data.GetProperty("server_url").GetString() != "https://admin.finance-ai.site"
            || data.GetProperty("username").GetString() != "admin")
            throw new InvalidOperationException("Login destination");
    }

    private sealed class ShellHandler : HttpMessageHandler
    {
        internal readonly TaskCompletionSource First = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Expire = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Authenticated { get; init; } = true;
        internal bool Deny { get; set; }
        internal int Uploads { get; private set; }
        private int login;
        private readonly TaskCompletionSource cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly string[] codes = ["errorEmptyOtp", "errorBadOtp", "errorOtpReused", "private-error"];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var route = request.RequestUri!.AbsolutePath;
            if (route == "/api/local/auth/login") CheckDestination(request);
            if (route == "/api/local/workstation" && request.Method == HttpMethod.Post)
            {
                await cancelled.Task.WaitAsync(token);
                return new HttpResponseMessage(HttpStatusCode.Conflict);
            }
            if (route == "/api/local/workstation/cancel") cancelled.TrySetResult();
            if (route == "/ipc/events")
            {
                await Expire.Task.WaitAsync(token);
                const string message = """data: {"authenticated":false,"instance_id":"test","session_id":"test","sequence":2,"updated_at":"2026-12-01T00:00:01Z"}""";
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(message + "\n\n") };
            }
            if (route == "/api/local/process" && ++Uploads == 1)
            {
                First.TrySetResult();
                await Resume.Task.WaitAsync(token);
            }
            var status = route == "/api/local/auth/login" || route == "/api/local/monitoring" && Deny
                ? HttpStatusCode.Unauthorized : HttpStatusCode.OK;
            object body = route switch
            {
                "/ipc/state" => new
                {
                    authenticated = Authenticated, instance_id = "test", session_id = "test", sequence = 1,
                    updated_at = "2026-12-01T00:00:00Z",
                    jobs = new[] { "completed", "error", "cancelled", "running", "skipped", "unknown" }
                        .Select(value => new { job_id = value, status = value })
                },
                "/api/local/agent-requests" => new[] { 1, 2 }.Select(id => new
                {
                    id, status = "pending", agent_name = "bank", document_name_ru = "Тест", document_name_en = "Test"
                }),
                "/api/local/workstation/cancel" => new { cancelled = true, model = "qwen2.5-7b" },
                "/api/local/workstation" => new
                {
                    configured = true, effective_location = "local", effective_model = "qwen2.5-7b",
                    recommended_location = "server", summary = "", benchmark = "", message = "",
                    limits = new
                    {
                        local = new { unit = "files", min = 1, max = 32, value = 1 },
                        transfer = new { unit = "files", min = 1, max = 32, value = 1 }
                    },
                    models = new[] { new { id = "qwen2.5-7b", name = "Qwen", actions_local = new[] { "install" }, cancellable = false } }
                },
                "/api/local/auth/login" => new { code = codes[login++], detail = "private-error" },
                "/api/local/monitoring" => new { stale = false, captured_at = "2026-12-01T00:00:00Z" },
                "/api/local/audit/logs" => new { items = Array.Empty<object>() },
                "/api/local/agent-requests/approve" => new { status = "ok" },
                "/api/local/process" => new { job_id = Guid.NewGuid() },
                _ => throw new InvalidOperationException("Unexpected request")
            };
            return new HttpResponseMessage(status) { Content = JsonContent.Create(body) };
        }
    }

    private sealed class AccessHandler : HttpMessageHandler
    {
        public int Pairs { get; private set; }
        public int Requests { get; private set; }
        public int Installs { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri!.AbsolutePath == "/api/local/auth/2fa/pair") CheckDestination(request);
            object body = request.RequestUri!.AbsolutePath switch
            {
                "/api/local/auth/2fa/pair" => new { secret = $"fixture-{++Pairs}" },
                "/api/local/security/enrollment" => new { active = false, supported = true },
                "/api/local/security/enrollment/request" => new
                {
                    request_id = $"request-{++Requests}", csr_sha256 = "test", csr_pem = "fixture"
                },
                "/api/local/security/enrollment/install" => new { count = ++Installs },
                _ => throw new NotSupportedException()
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) });
        }
    }
}
