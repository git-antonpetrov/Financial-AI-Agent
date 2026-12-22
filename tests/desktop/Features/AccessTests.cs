using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет вход, 2FA, привязку, смену языка, регистрацию устройства, настройки станции и сброс сеанса.</summary>
public sealed class AccessTests
{
    [Fact]
    /// <summary>Сохраняет и восстанавливает выбранный язык интерфейса в изолированном профиле.</summary>
    public void LanguagePreferenceRoundTrip()
    {
        AvaloniaHeadlessFixture.WithIsolatedProfile(() =>
        {
            foreach (bool english in new[] { true, false })
            {
                Assert.True(LanguagePreference.Save(english));
                Assert.Equal(english, LanguagePreference.Read());
            }
        });
    }

    [Fact]
    /// <summary>Отклоняет неполный код 2FA, исключает дублирование привязки и очищает секрет при закрытии.</summary>
    public async Task SignInOtpValidationAndPairingLifecycle()
    {
        using var handler = new AccessHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        int attempts = 0;
        using var login = new SignInViewModel(false, api, _ => Task.FromResult(++attempts > 0));

        await login.LoginAsync("test-password", "12345");
        Assert.Equal(0, attempts);
        Assert.Equal(login.Text.Invalid, login.Message);

        await login.PairAsync("test-password");
        await login.PairAsync("test-password");
        Assert.True(login.Pairing.Visible);
        Assert.Equal(1, handler.Pairs);

        login.Pairing.Clear();
        await login.PairAsync("test-password");
        Assert.True(login.Pairing.Visible);
        Assert.Equal(2, handler.Pairs);

        login.Dispose();
        Assert.Null(login.Pairing.Key);
        Assert.Null(login.Pairing.Qr);
    }

    [Fact]
    /// <summary>Показывает безопасные подсказки ошибок OTP, переключает язык и повторно открывает экран входа.</summary>
    public Task SignInOtpErrorCodesLanguageToggleAndReopen() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                var login = Assert.IsType<SignInViewModel>(shell.DataContext);
                foreach (string expected in new[] { login.Text.MissingOtp, login.Text.WrongOtp, login.Text.ReusedOtp, login.Text.Denied })
                {
                    await login.LoginAsync("test-password", "123456");
                    Assert.Equal(expected, login.Message);
                    Assert.DoesNotContain("private-error", login.Message, StringComparison.OrdinalIgnoreCase);
                }

                var page = shell.FindControl<ContentControl>("Page")!;
                var form = Assert.IsType<SignInView>(page.Content);
                Assert.False(shell.FindControl<Border>("Rail")!.IsVisible);
                var password = form.FindControl<TextBox>("Password")!;
                password.Text = "language-fixture";
                var code = form.FindControl<SecondFactorView>("Factor")!.Code;
                code.Text = "12-34 567";
                Assert.Equal("123456", code.Text);
                AvaloniaHeadlessFixture.Click(form, "Reveal");
                Assert.True(password.RevealPassword);
                bool initialEnglish = login.English;
                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var reopened = Assert.IsType<SignInViewModel>(shell.DataContext);
                Assert.NotEqual(initialEnglish, reopened.English);
                Assert.Same(form, page.Content);
                Assert.Equal("language-fixture", password.Text);
                Assert.False(password.RevealPassword);
                Assert.Equal("123456", code.Text);

                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var restored = Assert.IsType<SignInViewModel>(shell.DataContext);
                Assert.Equal(initialEnglish, restored.English);
            }
            finally
            {
                shell.Close();
            }
        }));

    /// <summary>Подтверждает привязку в отдельном окне и завершает сеанс по предупреждению о сертификате.</summary>
    [Fact]
    public Task FirstCodeAndCertificateWarning() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, AllowLogin = true, Warning = "relogin_required" };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var form = Assert.IsType<SignInView>(shell.FindControl<ContentControl>("Page")!.Content);
                var password = form.FindControl<TextBox>("Password")!;
                password.Text = "preserved";
                AvaloniaHeadlessFixture.Click(form, "Reveal");
                Assert.True(password.RevealPassword);
                AvaloniaHeadlessFixture.Click(form, "Certificate");
                Assert.False(password.RevealPassword);
                Assert.Equal(Assert.IsType<SignInViewModel>(form.DataContext).Text.Reveal,
                    ToolTip.GetTip(form.FindControl<Button>("Reveal")!));
                var certificate = Assert.Single(shell.OwnedWindows);
                Assert.IsType<EnrollmentView>(certificate.Content);
                Assert.Equal(shell.ActualThemeVariant, certificate.ActualThemeVariant);
                Assert.True(Assert.IsType<EnrollmentViewModel>(certificate.DataContext).CanRequest);
                certificate.Close();
                Assert.Equal("preserved", password.Text);
                var code = form.FindControl<SecondFactorView>("Factor")!.Code;
                code.Text = "123456";
                AvaloniaHeadlessFixture.Click(form, "Certificate");
                var enrollment = Assert.IsType<EnrollmentViewModel>(Assert.Single(shell.OwnedWindows).DataContext);
                await enrollment.RequestAsync();
                await enrollment.InstallAsync(enrollment.Id, () => Task.FromResult<Stream>(new MemoryStream([1])));
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(handler.CertificateInstalled);
                Assert.Empty(shell.OwnedWindows);
                Assert.True(string.IsNullOrEmpty(password.Text));
                Assert.True(string.IsNullOrEmpty(code.Text));
                AvaloniaHeadlessFixture.Click(form, "Pair");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var dialog = Assert.IsType<PairingView>(Assert.Single(shell.OwnedWindows));
                var login = Assert.IsType<SignInViewModel>(dialog.DataContext);
                Assert.Equal(shell.ActualThemeVariant, dialog.ActualThemeVariant);
                dialog.PairPassword.Text = "fixture";
                AvaloniaHeadlessFixture.Click(dialog, "Reveal");
                Assert.True(dialog.PairPassword.RevealPassword);
                AvaloniaHeadlessFixture.Click(dialog, "Fetch");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.False(dialog.PairPassword.RevealPassword);
                Assert.True(login.Pairing.Visible);
                AvaloniaHeadlessFixture.Click(dialog, "Confirm");
                Assert.Equal(login.Text.MissingOtp, login.Message);
                Assert.True(login.Pairing.Visible);
                dialog.FirstFactor.Code.Text = "123456";
                AvaloniaHeadlessFixture.Click(dialog, "Confirm");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(shell.SignedIn);
                Assert.Empty(shell.OwnedWindows);
                Assert.Null(login.Pairing.Key);
                Assert.True(string.IsNullOrEmpty(dialog.PairPassword.Text));
                Assert.True(shell.RenewalWarning.IsVisible);
                AvaloniaHeadlessFixture.Click(shell, "RenewalWarning");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.False(shell.SignedIn);
                Assert.False(shell.RenewalWarning.IsVisible);
            }
            finally { shell.Close(); }
        }));

    [Fact]
    /// <summary>Очищает защищённые поля после входа и сбрасывает данные сеанса при выходе.</summary>
    public Task SignInAndSignOutClearProtectedFieldsAndSession() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, AllowLogin = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                var signInView = Assert.IsType<SignInView>(page.Content);

                Assert.Null(signInView.FindControl<TextBox>("ServerUrl"));
                Assert.Null(signInView.FindControl<TextBox>("Username"));

                signInView.FindControl<TextBox>("Password")!.Text = "session-password-fixture";
                signInView.FindControl<SecondFactorView>("Factor")!.Code.Text = "123456";
                AvaloniaHeadlessFixture.Click(signInView, "SignIn");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                Assert.True(shell.SignedIn);
                Assert.True(string.IsNullOrEmpty(signInView.FindControl<TextBox>("Password")!.Text));
                Assert.True(string.IsNullOrEmpty(signInView.FindControl<SecondFactorView>("Factor")!.Code.Text));

                shell.UpdateLayout();
                var rail = shell.FindControl<Border>("Rail")!;
                Assert.True(rail.IsVisible);
                var width = rail.Width;
                AvaloniaHeadlessFixture.Click(shell, "Menu");
                Assert.True(rail.Width < width);
                foreach (var name in new[] { "LocalState", "RemoteState", "WorkState" })
                    Assert.True(shell.FindControl<Border>(name)!.IsEffectivelyVisible);
                AvaloniaHeadlessFixture.Click(shell, "Menu");
                Assert.Equal(width, rail.Width);
                AvaloniaHeadlessFixture.Click(shell, "Settings");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<ProcessingSettingsView>(page.Content);
                AvaloniaHeadlessFixture.Click(shell, "Back");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<OverviewView>(page.Content);
                AvaloniaHeadlessFixture.Click(shell, "Logout");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                Assert.False(shell.SignedIn);
                Assert.IsType<SignInViewModel>(shell.DataContext);
            }
            finally
            {
                shell.Close();
            }
        }));

    [Fact]
    /// <summary>Останавливает пакетную загрузку и переводит окно на вход при истечении сеанса по событиям IPC.</summary>
    public Task SessionResetOnExpiredEventsStopsBatch() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        await CheckBatchAsync(expire: true);
    });

    [Fact]
    /// <summary>Блокирует навигацию во время одобрения пакета и отзывает доступ при 401 от вложенного мониторинга без зацикливания.</summary>
    public Task BatchApprovalLocksNavigationAndNested401RevokesAccess() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        await CheckBatchAsync(expire: false);
    });

    [Fact]
    /// <summary>Проверяет запрос CSR, отбрасывание невалидного сертификата и успешную установку.</summary>
    public async Task EnrollmentWorkflowAndValidation()
    {
        using var handler = new AccessHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var enrollment = new EnrollmentViewModel(true, api);

        await enrollment.RefreshAsync();
        Assert.Equal("No active certificate", enrollment.Status);
        await enrollment.RequestAsync();
        await enrollment.RequestAsync();
        Assert.True(enrollment.HasPending);
        Assert.Equal(1, handler.Requests);

        Task InstallAsync(string? id, int length) => enrollment.InstallAsync(id, () =>
            Task.FromResult<Stream>(new MemoryStream(new byte[length])));

        await InstallAsync("other", 100);
        await InstallAsync(enrollment.Id, 32769);
        Assert.Equal(0, handler.Installs);

        await InstallAsync(enrollment.Id, 100);
        Assert.Equal(1, handler.Installs);
    }

    [Theory]
    [InlineData(false, "Недоступен TPM.")]
    [InlineData(true, "Срок действия сертификата истёк.")]
    /// <summary>Отображает явное состояние отказа регистрации без программной замены аппаратного ключа.</summary>
    public async Task EnrollmentFailuresShowExplicitStateWithoutSoftwareFallback(bool supported, string reason)
    {
        using var handler = new EnrollmentFailureHandler(supported, reason);
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var enrollment = new EnrollmentViewModel(false, api);

        await enrollment.RefreshAsync();

        Assert.Contains(reason, enrollment.Status);
        Assert.Contains(supported ? "Нет действующего сертификата" : enrollment.Text.Unavailable, enrollment.Status);
        Assert.DoesNotContain(enrollment.Text.Pending, enrollment.Status);
        Assert.Equal(supported, enrollment.CanRequest);
        Assert.False(enrollment.CanRenew);
        Assert.False(enrollment.HasPending);
        Assert.Equal(0, handler.RequestCalls);
    }

    [Fact]
    /// <summary>Поддерживает отмену установки модели в настройках рабочей станции.</summary>
    public Task WorkstationSettingsCancelsModelInstallation() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var stationApi = new LocalApi(12456, "test-secret", () => true, new ShellHandler());
        using var station = new ProcessingSettingsViewModel(false, stationApi, () => { });

        await station.RefreshAsync();
        Task install = station.SubmitAsync("install");
        Assert.True(station.CanCancel);

        await station.CancelAsync();
        await install;
        Assert.Equal(station.Text.Cancelled, station.Message);
    });

    [Fact]
    public Task WorkstationValidatesInstallsAndRestoresIndependentLimits() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new StationHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        int saved = 0;
        using (var station = new ProcessingSettingsViewModel(false, api, () => saved++))
        {
            await station.RefreshAsync();
            Assert.True(station.Initial);
            Assert.False(station.Local);
            Assert.Equal(1m, station.Files.Value);
            Assert.DoesNotContain("Hugging Face", station.Description);
            station.Local = true;
            station.Index = 1;
            Assert.Contains("Hugging Face", station.Description);
            Assert.Contains("SHA-256", station.Description);
            station.Files.Value = 0;
            await station.SubmitAsync("save");
            Assert.Equal(station.Text.FileRange(1, 32), station.Message);
            Assert.Empty(handler.Actions);
            station.Files.Value = 2;
            station.Transfers.Value = 5;
            var progress = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            station.PropertyChanged += (_, _) =>
            {
                if (station.Message == $"qwen2.5-7b · qwen.gguf · {1d:N1} / {2d:N1} МиБ") progress.TrySetResult();
            };
            Task install = station.SubmitAsync("install");
            try { await progress.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
            finally { handler.Finish.TrySetResult(); }
            await install;
            Assert.True(station.CanVerify);
            await station.SubmitAsync("verify");
            station.Local = false;
            await station.SubmitAsync("save");
            Assert.Equal(1, saved);
            Assert.Equal(new[] { "install", "verify", "save" }, handler.Actions);
        }
        using var reopened = new ProcessingSettingsViewModel(false, api, () => saved++);
        reopened.UpdateState(new ApplicationState("instance", "session", 1, DateTimeOffset.UtcNow, true,
            null, null, null, null, null, []));
        await reopened.RefreshAsync();
        Assert.False(reopened.Initial);
        Assert.False(reopened.Local);
        Assert.Equal(1, reopened.Index);
        Assert.Equal(2m, reopened.Files.Value);
        Assert.Equal(5m, reopened.Transfers.Value);
        Assert.Equal(4m, reopened.Server.Value);
        reopened.Server.Value = 33;
        await reopened.SaveServerAsync();
        Assert.Equal(reopened.Text.FileRange(1, 32), reopened.Message);
        reopened.Server.Value = 3;
        await reopened.SaveServerAsync();
        Assert.Equal(3m, reopened.Server.Value);
        Assert.Equal(5m, reopened.Transfers.Value);
        Assert.Equal(2m, reopened.Files.Value);
    });

    private sealed class StationHandler : HttpMessageHandler
    {
        internal List<string> Actions { get; } = [];
        internal TaskCompletionSource Finish { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private JsonElement? saved;

        private static object Count(int value) => new { unit = "files", min = 1, max = 32, value, editable = true };
        private static HttpResponseMessage Ok(object body) => new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/api/local/workstation/progress")
                return Ok(new { file = "qwen.gguf", received = 1048576, total = 2097152 });
            if (path == "/api/local/documents/processing-limit")
            {
                int count = request.Method == HttpMethod.Get ? 4 :
                    (await request.Content!.ReadFromJsonAsync<JsonElement>(token)).GetProperty("limit").GetInt32();
                return Ok(new { limits = new { server = Count(count) } });
            }
            Assert.Equal("/api/local/workstation", path);
            if (request.Method == HttpMethod.Post)
            {
                var data = await request.Content!.ReadFromJsonAsync<JsonElement>(token);
                Assert.Equal("qwen2.5-7b", data.GetProperty("model").GetString());
                string action = data.GetProperty("action").GetString()!;
                Actions.Add(action);
                if (action == "install") await Finish.Task.WaitAsync(token);
                if (action == "save") saved = data;
            }
            bool installed = Finish.Task.IsCompleted;
            return Ok(new
            {
                configured = saved.HasValue,
                effective_location = saved?.GetProperty("location").GetString() ?? "server",
                effective_model = saved?.GetProperty("model").GetString() ?? "qwen3-1.7b",
                recommended_location = "server", summary = "", benchmark = "", message = "",
                limits = new
                {
                    local = Count(saved?.GetProperty("limit").GetInt32() ?? 1),
                    transfer = Count(saved?.GetProperty("transfer_limit").GetInt32() ?? 1)
                },
                models = new[] { "qwen3-1.7b", "qwen2.5-7b" }.Select(id => new
                {
                    id, name = id, compatible = true, installed, provider = "huggingface", size_bytes = 2097152,
                    actions_local = new[] { installed ? "verify" : "install" }, actions_server = Array.Empty<string>(),
                    cancellable = false
                })
            });
        }
    }

    /// <summary>Проверяет блокировку навигации во время пакетного одобрения и отзыв доступа при 401 или истечении сеанса.</summary>
    private static Task CheckBatchAsync(bool expire) => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(async () =>
    {
        using var handler = new ShellHandler();
        var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
        string file = Path.GetTempFileName();
        try
        {
            shell.Show();
            await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
            var overview = Assert.IsType<OverviewViewModel>(shell.DataContext);
            Assert.Equal($"{overview.Text.Queue} · 1", overview.Queue);

            shell.Navigate(Route.Requests);
            await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
            var requests = Assert.IsType<RequestsViewModel>(shell.DataContext);
            foreach (var row in requests.Rows)
            {
                row.Chosen = true;
                row.SetFile(file);
            }

            Task decision = requests.DecideAsync(true);
            await handler.First.Task.WaitAsync(TimeSpan.FromSeconds(10));
            try
            {
                shell.Navigate(Route.Uploads);
                foreach (string name in new[] { "Back", "Home", "Language", "Logout" })
                {
                    var button = shell.FindControl<Button>(name)!;
                    Assert.False(button.IsEnabled);
                    button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                }
                if (expire)
                {
                    handler.Expire.TrySetResult();
                    await decision.WaitAsync(TimeSpan.FromSeconds(10));
                    Assert.False(shell.SignedIn);
                    Assert.IsType<SignInViewModel>(shell.DataContext);
                    Assert.Equal(1, handler.Uploads);
                    return;
                }
                Assert.Same(requests, shell.DataContext);
                Assert.False(requests.Token.IsCancellationRequested);
            }
            finally
            {
                handler.Resume.TrySetResult();
            }

            await decision.WaitAsync(TimeSpan.FromSeconds(10));
            Assert.Equal(2, handler.Uploads);
            Assert.Equal(2, requests.Sources.Count);
            Assert.IsType<UploadFormViewModel>(shell.DataContext);

            handler.Deny = true;
            int monitoringCallsBefore = handler.MonitoringCalls;
            shell.Navigate(Route.Overview);
            await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

            Assert.False(shell.SignedIn);
            Assert.Null(shell.DataContext);
            Assert.Null(shell.FindControl<ContentControl>("Page")!.Content);

            await Task.Delay(50);
            Assert.Equal(monitoringCallsBefore + 1, handler.MonitoringCalls);
        }
        finally
        {
            shell.Close();
            File.Delete(file);
        }
    });

    /// <summary>Проверяет фиксированный адрес сервера и логин в запросе входа.</summary>
    private static void CheckDestination(HttpRequestMessage request)
    {
        var data = JsonSerializer.Deserialize<JsonElement>(request.Content!.ReadAsStringAsync().GetAwaiter().GetResult());
        Assert.Equal("https://admin.finance-ai.site", data.GetProperty("server_url").GetString());
        Assert.Equal("admin", data.GetProperty("username").GetString());
    }

    /// <summary>Имитирует ответы локального API для проверки оболочки, входа, пакетов и настроек станции.</summary>
    private sealed class ShellHandler : HttpMessageHandler
    {
        internal readonly TaskCompletionSource First = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Expire = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal readonly TaskCompletionSource Resume = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal bool Authenticated { get; set; } = true;
        internal bool AllowLogin { get; init; }
        internal bool CertificateInstalled { get; private set; }
        internal string? Warning { get; init; }
        internal bool Deny { get; set; }
        internal int Uploads { get; private set; }
        internal int MonitoringCalls { get; private set; }
        private int login;
        private readonly TaskCompletionSource cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly string[] codes = ["errorEmptyOtp", "errorBadOtp", "errorOtpReused", "private-error"];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string route = request.RequestUri!.AbsolutePath;
            if (route == "/api/local/auth/login") CheckDestination(request);
            if (route == "/api/local/security/enrollment/install") CertificateInstalled = true;
            if (route == "/api/local/security/enrollment" && CertificateInstalled)
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (route == "/api/local/auth/logout")
            {
                Authenticated = false;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { status = "ok" }) };
            }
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
            if (route == "/api/local/monitoring") MonitoringCalls++;
            if (route == "/api/local/auth/login" && AllowLogin)
            {
                Authenticated = true;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { status = "ok" }) };
            }

            HttpStatusCode status = route == "/api/local/auth/login" || route == "/api/local/monitoring" && Deny
                ? HttpStatusCode.Unauthorized
                : HttpStatusCode.OK;
            object body = route switch
            {
                "/ipc/state" => new
                {
                    authenticated = Authenticated,
                    renewal = new { state = "idle", warning = Warning },
                    instance_id = "test",
                    session_id = Authenticated ? "test" : "anon",
                    sequence = 1,
                    updated_at = "2026-12-01T00:00:00Z",
                    jobs = new[] { "completed", "error", "cancelled", "running", "skipped", "unknown" }
                        .Select(value => new { job_id = value, status = value })
                },
                "/api/local/agent-requests" => new[] { 1, 2 }.Select(id => new
                {
                    id,
                    status = "pending",
                    agent_name = "bank",
                    document_name_ru = "Тест",
                    document_name_en = "Test"
                }),
                "/api/local/workstation/cancel" => new { cancelled = true, model = "qwen2.5-7b" },
                "/api/local/workstation" => new
                {
                    configured = true,
                    effective_location = "local",
                    effective_model = "qwen2.5-7b",
                    recommended_location = "server",
                    summary = "",
                    benchmark = "",
                    message = "",
                    limits = new
                    {
                        local = new { unit = "files", min = 1, max = 32, value = 1 },
                        transfer = new { unit = "files", min = 1, max = 32, value = 1 }
                    },
                    models = new[] { new { id = "qwen2.5-7b", name = "Qwen", actions_local = new[] { "install" }, cancellable = false } }
                },
                "/api/local/auth/2fa/pair" => new { secret = "fixture" },
                "/api/local/security/enrollment/request" => new { request_id = "test", csr_sha256 = "test", csr_pem = "fixture" },
                "/api/local/security/enrollment/install" => new { status = "ok" },
                "/api/local/security/enrollment" => new { active = false, supported = true },
                "/api/local/auth/login" => new { code = codes[login++], detail = "private-error" },
                "/api/local/monitoring" => new { stale = false, captured_at = "2026-12-01T00:00:00Z" },
                "/api/local/audit/logs" => new { items = Array.Empty<object>() },
                "/api/local/agent-requests/approve" => new { status = "ok" },
                "/api/local/process" => new { job_id = Guid.NewGuid() },
                _ => throw new InvalidOperationException($"Unexpected request: {route}")
            };
            return new HttpResponseMessage(status) { Content = JsonContent.Create(body) };
        }
    }

    /// <summary>Имитирует локальный API привязки 2FA и регистрации сертификата устройства.</summary>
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
                    request_id = $"request-{++Requests}",
                    csr_sha256 = "test",
                    csr_pem = "fixture"
                },
                "/api/local/security/enrollment/install" => new { count = ++Installs },
                _ => throw new NotSupportedException()
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) });
        }
    }

    /// <summary>Имитирует отказы регистрации устройства: отсутствие провайдера или истёкший сертификат.</summary>
    private sealed class EnrollmentFailureHandler(bool supported, string reason) : HttpMessageHandler
    {
        public int RequestCalls { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.RequestUri!.AbsolutePath == "/api/local/security/enrollment/request")
            {
                RequestCalls++;
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.BadRequest));
            }
            if (request.RequestUri.AbsolutePath != "/api/local/security/enrollment")
                throw new NotSupportedException(request.RequestUri.AbsolutePath);

            object payload = new { supported, active = false, reason };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(payload) });
        }
    }
}
