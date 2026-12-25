using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Presenters;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.LogicalTree;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Avalonia.Interactivity;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет вход, 2FA, привязку, смену языка, регистрацию устройства, настройки станции и сброс сеанса.</summary>
public sealed class AccessTests
{
    /// <summary>До получения настроек станции форма входа не должна появляться даже на один кадр.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task StartupWaitsForStation(bool configured) => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, WaitForStation = true, Configured = configured };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await handler.First.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var page = shell.FindControl<ContentControl>("Page")!;
                Assert.IsNotType<SignInView>(page.Content);
                handler.Resume.TrySetResult();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal(1, handler.StationReads);
                if (configured) Assert.IsType<SignInView>(page.Content);
                else Assert.IsType<ProcessingSettingsView>(page.Content);
            }
            finally
            {
                handler.Resume.TrySetResult();
                shell.Close();
            }
        }));

    /// <summary>Проверяет подсказки для входа и привязки без утечки подробностей ошибки.</summary>
    [Theory]
    [InlineData("windows_software_key", "программный")]
    [InlineData("errorBadPassword", "Проверь пароль")]
    [InlineData("certificate_error", "Проверь сертификат")]
    public async Task AccessFailureHints(string code, string hint)
    {
        var error = new ApiException(401, JsonSerializer.SerializeToElement(new { code, detail = "private-error" }));
        using var api = new LocalApi(12456, "test-secret", () => true, new AccessHandler());
        using var login = new SignInViewModel(false, api, _ => throw error);
        await login.LoginAsync("fixture", "123456");
        Assert.Contains(hint, login.Message);
        Assert.Equal(login.Message, login.Text.AuthenticationError(error, pairing: true));
        Assert.DoesNotContain("private-error", login.Message);
    }

    /// <summary>Отличает подтверждённую привязку от отказа в доступе к QR.</summary>
    [Fact]
    public void PairingRequiresExplicitEnrollmentCode()
    {
        var text = DesktopText.For(false);
        var denied = new ApiException(403, JsonSerializer.SerializeToElement(new { code = "forbidden" }));
        var enrolled = new ApiException(403, JsonSerializer.SerializeToElement(new { code = "already_enrolled" }));
        Assert.Equal(text.PermissionDenied, text.AuthenticationError(denied, pairing: true));
        Assert.Contains("уже настроена", text.AuthenticationError(enrolled, pairing: true));
    }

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
        Assert.Equal(login.Text.OtpLength, login.Message);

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
                shell.UpdateLayout();
                var button = form.FindControl<Button>("Reveal")!;
                var presenter = password.GetVisualDescendants().OfType<TextPresenter>().Single();
                foreach (bool reveal in new[] { true, false, true })
                {
                    var point = button.TranslatePoint(new Point(20, 20), shell)!.Value;
                    shell.MouseMove(point);
                    shell.MouseDown(point, MouseButton.Left);
                    shell.MouseUp(point, MouseButton.Left);
                    shell.UpdateLayout();
                    Assert.Equal(reveal, password.RevealPassword);
                    Assert.Equal(reveal, presenter.RevealPassword);
                    Assert.Equal('●', password.PasswordChar);
                }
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

    /// <summary>Подтверждает привязку на странице входа и завершает сеанс по предупреждению о сертификате.</summary>
    [Fact]
    public Task FirstCodeAndCertificateWarning() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, AllowLogin = true, WaitForInstall = true, Warning = "relogin_required" };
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
                Assert.Empty(shell.OwnedWindows);
                var page = shell.FindControl<ContentControl>("Page")!;
                var certificate = Assert.IsType<EnrollmentView>(page.Content);
                Assert.Equal(shell.ActualThemeVariant, certificate.ActualThemeVariant);
                Assert.True(Assert.IsType<EnrollmentViewModel>(certificate.DataContext).CanRequest);
                AvaloniaHeadlessFixture.Click(certificate, "CancelButton");
                Assert.Same(form, page.Content);
                Assert.Equal("preserved", password.Text);
                var code = form.FindControl<SecondFactorView>("Factor")!.Code;
                code.Text = "123456";
                AvaloniaHeadlessFixture.Click(form, "Certificate");
                var enrollment = Assert.IsType<EnrollmentViewModel>(Assert.IsType<EnrollmentView>(page.Content).DataContext);
                await enrollment.RequestAsync();
                var installing = enrollment.InstallAsync(enrollment.Id, () => Task.FromResult<Stream>(new MemoryStream([1])));
                try
                {
                    await handler.First.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    foreach (string name in new[] { "Back", "Home", "Language" })
                    {
                        var button = shell.FindControl<Button>(name)!;
                        Assert.False(button.IsEnabled);
                        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    }
                    shell.Navigate(Route.Login);
                    Assert.Same(enrollment, shell.DataContext);
                    Assert.False(enrollment.Token.IsCancellationRequested);
                }
                finally { handler.Resume.TrySetResult(); }
                await installing;
                Assert.True(shell.FindControl<Button>("Language")!.IsEnabled);
                Assert.False(string.IsNullOrEmpty(shell.FindControl<TextBlock>("ToastText")!.Text));
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(handler.CertificateInstalled);
                Assert.Empty(shell.OwnedWindows);
                Assert.True(string.IsNullOrEmpty(password.Text));
                Assert.True(string.IsNullOrEmpty(code.Text));
                form = Assert.IsType<SignInView>(page.Content);
                AvaloniaHeadlessFixture.Click(form, "Pair");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Empty(shell.OwnedWindows);
                shell.UpdateLayout();
                var dialog = Assert.IsType<PairingView>(form.FindControl<ContentControl>("Setup")!.Content);
                var login = Assert.IsType<SignInViewModel>(dialog.DataContext);
                Assert.Equal(shell.ActualThemeVariant, dialog.ActualThemeVariant);
                dialog.PairPassword.Text = "fixture";
                AvaloniaHeadlessFixture.Click(dialog, "Reveal");
                Assert.True(dialog.PairPassword.RevealPassword);
                AvaloniaHeadlessFixture.Click(dialog, "Fetch");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.False(dialog.PairPassword.RevealPassword);
                Assert.True(login.Pairing.Visible);
                Assert.True(login.Pairing.HasImage);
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
                await Task.Delay(250);
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.True(rail.Width < width);
                foreach (var name in new[] { "LocalState", "RemoteState", "WorkState" })
                    Assert.True(shell.FindControl<Border>(name)!.IsEffectivelyVisible);
                AvaloniaHeadlessFixture.Click(shell, "Menu");
                await Task.Delay(250);
                AvaloniaHeadlessPlatform.ForceRenderTimerTick();
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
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

        Assert.Equal(reason, enrollment.Message);
        Assert.Contains(supported ? "Нет действующего сертификата" : enrollment.Text.Unavailable, enrollment.Status);
        Assert.DoesNotContain(enrollment.Text.Pending, enrollment.Status);
        Assert.Equal(supported, enrollment.CanRequest);
        Assert.False(enrollment.CanRenew);
        Assert.False(enrollment.HasPending);
        Assert.Equal(0, handler.RequestCalls);
    }

    /// <summary>Проверяет доступность кнопки «Создать запрос» после входа с активным сертификатом и совместное размещение с кнопкой продления без наложения.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task EnrollmentAllowsRequestWhenSignedInWithActiveCertificateAndNoOverlapWithRenew(bool renewalDue) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ActiveCertificateHandler(renewalDue);
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var enrollment = new EnrollmentViewModel(false, api);
        enrollment.UpdateState(new ApplicationState("instance", "session", 1, DateTimeOffset.UtcNow, true,
            "admin", "admin", true, null, null, []));
        var view = new EnrollmentView { DataContext = enrollment };
        var window = new Window { Width = 1000, Height = 640, Content = view };
        try
        {
            window.Show();
            await enrollment.RefreshAsync();
            window.UpdateLayout();

            Assert.True(enrollment.CanRequest);
            Assert.Equal(renewalDue, enrollment.CanRenew);

            var requestButton = view.FindControl<Button>("RequestButton")!;
            var renewButton = view.FindControl<Button>("RenewButton")!;
            Assert.True(requestButton.IsEffectivelyVisible);
            Assert.Equal(renewalDue, renewButton.IsEffectivelyVisible);

            if (renewalDue)
            {
                double renewRight = renewButton.TranslatePoint(new Point(renewButton.Bounds.Width, 0), window)!.Value.X;
                double requestLeft = requestButton.TranslatePoint(new Point(0, 0), window)!.Value.X;
                Assert.True(renewRight <= requestLeft + 1, $"Кнопки продления и создания запроса накладываются: {renewRight:F1} > {requestLeft:F1}.");
            }

            await enrollment.RequestAsync();
            Assert.True(enrollment.HasPending);
            Assert.False(enrollment.CanRequest);
        }
        finally { window.Close(); }
    });

    /// <summary>Имитирует локальный API с активным сертификатом устройства и опциональным требованием продления.</summary>
    private sealed class ActiveCertificateHandler(bool renewalDue) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            object body = request.RequestUri!.AbsolutePath switch
            {
                "/api/local/security/enrollment" => new
                {
                    supported = true,
                    active = true,
                    renewal_due = renewalDue,
                    expires_at = "2027-01-01T00:00:00Z"
                },
                "/api/local/security/enrollment/request" => new
                {
                    request_id = "req-active-1",
                    csr_sha256 = "sha256-test",
                    csr_pem = "-----BEGIN CERTIFICATE REQUEST-----"
                },
                _ => throw new NotSupportedException(request.RequestUri.AbsolutePath)
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(body) });
        }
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
                if (station.Message == $"qwen3-vl-8b-instruct · qwen.gguf · {1d:N1} / {2d:N1} МиБ") progress.TrySetResult();
            };
            Task install = station.SubmitAsync("install");
            try { await progress.Task.WaitAsync(TimeSpan.FromSeconds(5)); }
            finally { handler.Finish.TrySetResult(); }
            await install;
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
                Assert.Equal("qwen3-vl-8b-instruct", data.GetProperty("model").GetString());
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
                effective_model = saved?.GetProperty("model").GetString() ?? "qwen3-vl-2b",
                recommended_location = "server", summary = "", benchmark = "", message = "",
                limits = new
                {
                    local = Count(saved?.GetProperty("limit").GetInt32() ?? 1),
                    transfer = Count(saved?.GetProperty("transfer_limit").GetInt32() ?? 1)
                },
                models = new[] { "qwen3-vl-2b", "qwen3-vl-8b-instruct" }.Select(id => new
                {
                    id, name = id, compatible = true, installed, provider = "huggingface", size_bytes = 2097152,
                    actions_local = new[] { installed ? "verify" : "install" }, actions_server = Array.Empty<string>(),
                    cancellable = false
                })
            });
        }
    }

    /// <summary>Сохраняет вкладку каталога при смене языка, проверяет Cancel на Enrollment и анимацию Rail.</summary>
    [Fact]
    public Task LanguageSwitchPreservesCatalogModeUploadGroupEnrollmentCancelAndRailTransitions() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler();
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                var rail = shell.FindControl<Border>("Rail")!;
                var chevron = shell.FindControl<Avalonia.Controls.Shapes.Path>("Chevron")!;
                Assert.True(rail.ClipToBounds);
                Assert.NotEmpty(rail.Transitions!);
                Assert.NotEmpty(chevron.Transitions!);

                shell.Navigate(Route.Catalog);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var catalog = Assert.IsType<CatalogViewModel>(shell.DataContext);
                await catalog.LoadAsync(CatalogMode.Registry);
                Assert.Equal(CatalogMode.Registry, catalog.Mode);

                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var catalogAfter = Assert.IsType<CatalogViewModel>(shell.DataContext);
                Assert.Equal(CatalogMode.Registry, catalogAfter.Mode);
                Assert.True(catalogAfter.IsRegistry);

                shell.Navigate(Route.Uploads);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<UploadFormViewModel>(shell.DataContext);

                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<UploadFormViewModel>(shell.DataContext);

                shell.Navigate(Route.Enrollment);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                var enrollmentView = Assert.IsType<EnrollmentView>(page.Content);
                var enrollmentModel = Assert.IsType<EnrollmentViewModel>(enrollmentView.DataContext);
                var cancelButton = enrollmentView.FindControl<Button>("CancelButton")!;
                Assert.True(cancelButton.IsVisible);
                await enrollmentModel.RequestAsync();
                Assert.True(enrollmentModel.HasPending);
                Assert.True(cancelButton.IsVisible);
                AvaloniaHeadlessFixture.Click(enrollmentView, "CancelButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<UploadFormView>(page.Content);
            }
            finally
            {
                shell.Close();
            }
        }));

    /// <summary>Проверяет переход на страницу подтверждения и очистку файлов при отмене.</summary>
    [Fact]
    public Task ApprovalReturnsToRequestList() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler();
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.Navigate(Route.Requests);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var requests = Assert.IsType<RequestsViewModel>(shell.DataContext);
                var view = Assert.IsType<RequestsView>(shell.FindControl<ContentControl>("Page")!.Content);
                var list = view.Content;
                requests.Rows[0].Chosen = true;
                shell.UpdateLayout();
                view.GetVisualDescendants().OfType<Button>().Single(b => Equals(b.Content, requests.Text.Approve))
                    .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Empty(shell.OwnedWindows);
                var approval = Assert.IsType<ApprovalDialog>(view.Content);
                var row = Assert.Single(requests.Batch);
                row.SetFile("test.pdf");
                shell.UpdateLayout();
                approval.GetVisualDescendants().OfType<Button>().Single(b => Equals(b.Content, requests.Text.Back))
                    .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                Assert.Same(list, view.Content);
                Assert.Empty(requests.Batch);
                Assert.Null(row.FilePath);
            }
            finally { shell.Close(); }
        }));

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
        internal bool Configured { get; init; } = true;
        internal bool WaitForStation { get; init; }
        internal int StationReads { get; private set; }
        internal bool AllowLogin { get; init; }
        internal bool WaitForInstall { get; init; }
        internal bool CertificateInstalled { get; private set; }
        internal string? Warning { get; init; }
        internal bool Deny { get; set; }
        internal string? Role { get; init; }
        internal int Uploads { get; private set; }
        internal int MonitoringCalls { get; private set; }
        private int login;
        private readonly TaskCompletionSource cancelled = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly string[] codes = ["errorEmptyOtp", "errorBadOtp", "errorOtpReused", "private-error"];

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string route = request.RequestUri!.AbsolutePath;
            if (route == "/api/local/auth/login") CheckDestination(request);
            if (route == "/api/local/security/enrollment/install")
            {
                if (WaitForInstall)
                {
                    First.TrySetResult();
                    await Resume.Task.WaitAsync(token);
                }
                CertificateInstalled = true;
            }
            if (route == "/api/local/security/enrollment" && CertificateInstalled)
                return new HttpResponseMessage(HttpStatusCode.ServiceUnavailable);
            if (route == "/api/local/auth/logout")
            {
                Authenticated = false;
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = JsonContent.Create(new { status = "ok" }) };
            }
            if (route == "/api/local/workstation" && request.Method == HttpMethod.Get && WaitForStation)
            {
                StationReads++;
                First.TrySetResult();
                await Resume.Task.WaitAsync(token);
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
                    username = "admin",
                    role = Role,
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
                "/api/local/workstation/cancel" => new { cancelled = true, model = "qwen3-vl-8b-instruct" },
                "/api/local/workstation" => new
                {
                    configured = Configured,
                    effective_location = "local",
                    effective_model = "qwen3-vl-8b-instruct",
                    recommended_location = "server",
                    summary = "",
                    benchmark = "",
                    message = "",
                    limits = new
                    {
                        local = new { unit = "files", min = 1, max = 32, value = 1 },
                        transfer = new { unit = "files", min = 1, max = 32, value = 1 }
                    },
                    models = new[] { new { id = "qwen3-vl-8b-instruct", name = "Qwen", installed = true, actions_local = new[] { "install" }, cancellable = false } }
                },
                "/api/local/auth/2fa/pair" => new
                {
                    secret = "fixture",
                    qr_svg = "<svg xmlns='http://www.w3.org/2000/svg'><path d='M4,4H5V5H4z'/></svg>"
                },
                "/api/local/security/enrollment/request" => new { request_id = "test", csr_sha256 = "test", csr_pem = "fixture" },
                "/api/local/security/enrollment/install" => new { status = "ok" },
                "/api/local/security/enrollment" => new { active = false, supported = true },
                "/api/local/auth/login" => new { code = codes[login++], detail = "private-error" },
                "/api/local/monitoring" => new { stale = false, captured_at = "2026-12-01T00:00:00Z" },
                "/api/local/audit/logs" => new { items = Array.Empty<object>() },
                "/api/local/agent-requests/approve" => new { status = "ok" },
                "/api/local/process" => new { job_id = Guid.NewGuid() },
                "/api/local/documents" or "/api/local/documents/registry" or "/api/local/documents/history" => new { total = 0, items = Array.Empty<object>() },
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

    /// <summary>Проверяет экран установки локальной модели: прогресс, красную ленту ошибки, повтор, блокировку навигации и автопереход.</summary>
    [Fact]
    public Task ModelInstallFlowProgressCancelRetryBackAndLocksNavigation() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler { Authenticated = false, Configured = false, Installed = false, HoldInstall = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                var settingsView = Assert.IsType<ProcessingSettingsView>(page.Content);
                var settings = Assert.IsType<ProcessingSettingsViewModel>(settingsView.DataContext);
                Assert.True(settings.Local);
                Assert.False(settings.SelectedInstalled);

                AvaloniaHeadlessFixture.Click(settingsView, "Save");
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var installView = Assert.IsType<ModelInstallView>(page.Content);
                var install = Assert.IsType<ModelInstallViewModel>(installView.DataContext);
                Assert.True(install.Installing);
                Assert.False(install.Failed);
                Assert.Null(installView.FindControl<Button>("CancelButton"));
                Assert.Equal(install.Text.Cancel, installView.FindControl<Button>("BackButton")!.Content);
                Assert.False(shell.FindControl<Button>("Welcome")!.IsEnabled);

                var progressSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                var verifySeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                install.PropertyChanged += (_, _) =>
                {
                    if (install.CurrentFile == "qwen.gguf" && !install.Indeterminate && install.Progress >= 50)
                        progressSeen.TrySetResult();
                    if (install.StageText == install.Text.TestingPackage && install.Indeterminate)
                        verifySeen.TrySetResult();
                };
                await progressSeen.Task.WaitAsync(TimeSpan.FromSeconds(5));
                handler.ProgressFile = "";
                await verifySeen.Task.WaitAsync(TimeSpan.FromSeconds(5));

                shell.Navigate(Route.Login);
                shell.Navigate(Route.Overview);
                Assert.Same(installView, page.Content);

                handler.ReleaseInstall();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(handler.Installed);
                Assert.IsType<SignInView>(page.Content);
                Assert.True(shell.FindControl<Button>("Welcome")!.IsEnabled);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Проверяет отмену активной загрузки, откат станции на сервер и снятие блокировки навигации.</summary>
    [Fact]
    public Task ModelInstallBackDuringActiveDownloadCancelsAndDeferOrServerUnlocks() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler { Authenticated = false, Configured = false, Installed = false, HoldInstall = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                var settingsView = Assert.IsType<ProcessingSettingsView>(page.Content);

                AvaloniaHeadlessFixture.Click(settingsView, "Save");
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var installView = Assert.IsType<ModelInstallView>(page.Content);

                AvaloniaHeadlessFixture.Click(installView, "BackButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal(1, handler.CancelCalls);
                Assert.Equal("server", handler.Location);
                Assert.IsType<SignInView>(page.Content);
                Assert.True(shell.FindControl<Button>("Welcome")!.IsEnabled);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Проверяет работу кнопки «Настроить позже» при первичном запуске без сохранённой локальной модели.</summary>
    [Fact]
    public Task InitialStartupAllowsDeferBeforeSavingLocalModel() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler { Authenticated = false, Configured = false, Installed = false };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                var settingsView = Assert.IsType<ProcessingSettingsView>(page.Content);
                var settings = Assert.IsType<ProcessingSettingsViewModel>(settingsView.DataContext);
                Assert.True(settings.CanDefer);
                Assert.True(settingsView.FindControl<Button>("LaterButton")!.IsVisible);

                AvaloniaHeadlessFixture.Click(settingsView, "LaterButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<SignInView>(page.Content);
            }
            finally { shell.Close(); }
        }));

    /// <summary>Проверяет запуск сразу на экране установки при перезапуске с неустановленной локальной моделью и блокировку выхода.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task StartupOpensModelInstallWhenConfiguredLocalModelNotInstalledAndLocksLogout(bool authenticated) =>
        AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
            AvaloniaHeadlessFixture.RunAsync(async () =>
            {
                using var handler = new ModelInstallFlowHandler
                {
                    Authenticated = authenticated,
                    Configured = true,
                    Installed = false,
                    HoldInstall = true
                };
                var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
                try
                {
                    shell.Show();
                    await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                    var page = shell.FindControl<ContentControl>("Page")!;
                    var installView = Assert.IsType<ModelInstallView>(page.Content);
                    Assert.False(shell.CanClose(isProgrammatic: false));
                    Assert.True(shell.CanClose(isProgrammatic: true));
                    Assert.False(shell.FindControl<Button>("Logout")!.IsEnabled);
                    Assert.False(shell.FindControl<Button>("Welcome")!.IsEnabled);
                    if (authenticated)
                    {
                        Assert.False(shell.FindControl<StackPanel>("Side")!.IsEnabled);
                        Assert.False(shell.FindControl<Button>("Settings")!.IsEnabled);
                    }

                    shell.FindControl<Button>("Logout")!.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    shell.Navigate(authenticated ? Route.Overview : Route.Login);
                    Assert.Same(installView, page.Content);

                    handler.ReleaseInstall();
                    await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                    Assert.True(handler.Installed);
                    Assert.True(shell.CanClose(isProgrammatic: false));
                    if (authenticated) Assert.IsType<OverviewView>(page.Content);
                    else Assert.IsType<SignInView>(page.Content);
                }
                finally
                {
                    handler.ReleaseInstall();
                    shell.Close();
                }
            }));

    /// <summary>Проверяет красную 100%-ю ленту ошибки, смену языка без перезапуска и выход по кнопке «Отмена» с откатом на сервер.</summary>
    [Fact]
    public Task ModelInstallLanguageSwitchAfterCancelOrErrorDoesNotRestartDownload() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = false,
                Configured = true,
                Installed = false,
                FailNextInstall = true
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();
                var page = shell.FindControl<ContentControl>("Page")!;
                var installView = Assert.IsType<ModelInstallView>(page.Content);
                var install = Assert.IsType<ModelInstallViewModel>(installView.DataContext);
                var strip = installView.FindControl<SegmentStrip>("DownloadProgress")!;

                Assert.True(install.Failed);
                Assert.True(install.IsError);
                Assert.False(install.Indeterminate);
                Assert.Equal(100, install.Progress);
                Assert.False(strip.AnimationActive);
                Assert.Contains("failed", strip.Classes);
                Assert.Equal(install.Text.Failed, install.StageText);
                int installsAfterError = handler.InstallCalls;
                bool initialEnglish = install.English;

                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();
                var translatedView = Assert.IsType<ModelInstallView>(page.Content);
                var translated = Assert.IsType<ModelInstallViewModel>(translatedView.DataContext);
                var translatedStrip = translatedView.FindControl<SegmentStrip>("DownloadProgress")!;
                Assert.NotEqual(initialEnglish, translated.English);
                Assert.Equal(installsAfterError, handler.InstallCalls);
                Assert.False(translated.Installing);
                Assert.True(translated.Failed);
                Assert.False(translated.Indeterminate);
                Assert.Equal(100, translated.Progress);
                Assert.Contains("failed", translatedStrip.Classes);
                Assert.Equal(translated.Text.Failed, translated.StageText);

                AvaloniaHeadlessFixture.Click(translatedView, "BackButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal("server", handler.Location);
                Assert.IsType<SignInView>(page.Content);
                Assert.True(shell.FindControl<Button>("Welcome")!.IsEnabled);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Проверяет отсутствие кнопок отчётов в Health.Flyout и работу кнопки «Отмена» в настройках станции после входа.</summary>
    [Fact]
    public Task HealthFlyoutOmitsReportButtonsAndSettingsCancelReturnsBack() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = true,
                Configured = true,
                Location = "server",
                Installed = false
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                Assert.IsType<OverviewView>(page.Content);

                var flyout = Assert.IsType<Flyout>(shell.FindControl<Button>("Health")!.Flyout);
                var flyoutRoot = Assert.IsType<Border>(flyout.Content);
                Assert.Null(shell.FindControl<Button>("RuntimeReport"));
                Assert.Null(shell.FindControl<Button>("CertificateReport"));
                Assert.Empty(flyoutRoot.GetLogicalDescendants().OfType<Button>());
                Assert.NotNull(shell.FindControl<TextBlock>("HealthConnection"));
                Assert.NotNull(shell.FindControl<TextBlock>("HealthDetails"));
                Assert.NotNull(shell.FindControl<TextBlock>("HealthSummary"));

                shell.Navigate(Route.Audit);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<AuditView>(page.Content);

                AvaloniaHeadlessFixture.Click(shell, "Settings");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();
                var settingsView = Assert.IsType<ProcessingSettingsView>(page.Content);
                var settings = Assert.IsType<ProcessingSettingsViewModel>(settingsView.DataContext);
                Assert.False(settingsView.FindControl<Button>("LaterButton")!.IsVisible);
                var cancelButton = settingsView.FindControl<Button>("CancelButton")!;
                Assert.True(cancelButton.IsVisible);
                Assert.Equal(settings.Text.Cancel, cancelButton.Content);

                AvaloniaHeadlessFixture.Click(settingsView, "CancelButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.IsType<AuditView>(page.Content);
            }
            finally
            {
                shell.Close();
            }
        }));

    /// <summary>Проверяет, что отмена на обязательном экране установки при старте авторизованной сессии откатывает станцию на сервер и разблокирует меню.</summary>
    [Fact]
    public Task StartupModelInstallCancelRevertsToServerAndUnlocksSignedInShell() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = true,
                Configured = true,
                Location = "local",
                Installed = false,
                HoldInstall = true
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var page = shell.FindControl<ContentControl>("Page")!;
                var installView = Assert.IsType<ModelInstallView>(page.Content);
                Assert.False(shell.FindControl<StackPanel>("Side")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Settings")!.IsEnabled);

                AvaloniaHeadlessFixture.Click(installView, "BackButton");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal(1, handler.CancelCalls);
                Assert.Equal("server", handler.Location);
                Assert.IsType<OverviewView>(page.Content);
                Assert.True(shell.FindControl<StackPanel>("Side")!.IsEnabled);
                Assert.True(shell.FindControl<Button>("Settings")!.IsEnabled);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Проверяет повторную установку после ошибки: сброс класса failed, прогресса и успешное завершение.</summary>
    [Fact]
    public Task ModelInstallRetryAfterFailureClearsFailedStateAndCompletes() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = false,
                Configured = true,
                Location = "local",
                Installed = false,
                FailNextInstall = true
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();
                var page = shell.FindControl<ContentControl>("Page")!;
                var installView = Assert.IsType<ModelInstallView>(page.Content);
                var install = Assert.IsType<ModelInstallViewModel>(installView.DataContext);
                var strip = installView.FindControl<SegmentStrip>("DownloadProgress")!;

                Assert.True(install.Failed);
                Assert.Equal(100, install.Progress);
                Assert.Contains("failed", strip.Classes);
                Assert.True(installView.FindControl<Button>("RetryButton")!.IsVisible);

                handler.FailNextInstall = false;
                handler.HoldInstall = true;
                AvaloniaHeadlessFixture.Click(installView, "RetryButton");
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                shell.UpdateLayout();

                Assert.False(install.Failed);
                Assert.DoesNotContain("failed", strip.Classes);
                Assert.Equal(0, install.Progress);
                Assert.True(install.Indeterminate);

                handler.ReleaseInstall();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(handler.Installed);
                Assert.IsType<SignInView>(page.Content);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Проверяет, что во время отката CancelAndExitAsync кнопка повтора отключена и StartInstallAsync игнорируется.</summary>
    [Fact]
    public Task ModelInstallRetryBlockedDuringCancelAndExit() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ModelInstallFlowHandler
        {
            Authenticated = false,
            Configured = true,
            Location = "local",
            Installed = false,
            FailNextInstall = true,
            HoldSave = true
        };
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        bool exited = false;
        using var model = new ModelInstallViewModel(false, api,
            new ModelInstallRequest("qwen3-vl-4b", "Qwen 3 VL 4B", 2, 2),
            () => { },
            () => exited = true);
        var view = new ModelInstallView { DataContext = model };
        var window = new Window { Width = 800, Height = 640, Content = view };
        try
        {
            window.Show();
            await model.StartInstallAsync();
            window.UpdateLayout();
            Assert.True(model.Failed);
            Assert.True(model.CanRetry);
            int installsBeforeCancel = handler.InstallCalls;

            Task exiting = model.CancelAndExitAsync();
            await handler.SaveStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            window.UpdateLayout();

            Assert.False(model.CanRetry);
            Assert.False(view.FindControl<Button>("RetryButton")!.IsVisible);
            await model.StartInstallAsync();
            Assert.Equal(installsBeforeCancel, handler.InstallCalls);

            handler.ReleaseSave();
            await exiting.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(exited);
            Assert.Equal("server", handler.Location);
            Assert.Equal(installsBeforeCancel, handler.InstallCalls);
        }
        finally
        {
            handler.ReleaseSave();
            window.Close();
        }
    });

    /// <summary>Проверяет, что успешное завершение установки во время CancelAndExitAsync переводит пользователя в обзор без зависания.</summary>
    [Fact]
    public Task ModelInstallSuccessDuringCancelCompletesAndNavigatesToOverview() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = true,
                Configured = true,
                Location = "local",
                Installed = false,
                HoldInstall = true,
                HoldCancel = true
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var page = shell.FindControl<ContentControl>("Page")!;
                var installView = Assert.IsType<ModelInstallView>(page.Content);

                AvaloniaHeadlessFixture.Click(installView, "BackButton");
                await handler.CancelStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

                // Установка успешно завершается, пока запрос /cancel ещё выполняется.
                handler.ReleaseInstall();
                await Task.Delay(50);
                handler.ReleaseCancel(cancelled: false);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                Assert.True(handler.Installed);
                Assert.Equal("local", handler.Location);
                Assert.IsType<OverviewView>(page.Content);
                Assert.True(shell.FindControl<StackPanel>("Side")!.IsEnabled);
            }
            finally
            {
                handler.ReleaseInstall();
                handler.ReleaseCancel(cancelled: false);
                shell.Close();
            }
        }));

    /// <summary>Проверяет скрытие кнопки «Отмена» в настройках станции при активной блокировке deferBlocked после входа.</summary>
    [Fact]
    public Task ProcessingSettingsHidesCancelWhenSignedInAndDeferBlocked() => AvaloniaHeadlessFixture.RunAsync(() =>
    {
        using var handler = new ModelInstallFlowHandler { Authenticated = true, Configured = true, Location = "local" };
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var model = new ProcessingSettingsViewModel(false, api, () => { }, deferBlocked: true);
        model.UpdateState(new ApplicationState(
            "test",
            "session",
            1,
            DateTimeOffset.UtcNow,
            true,
            "admin",
            "superadmin",
            true,
            null,
            null,
            [],
            null,
            null));
        var view = new ProcessingSettingsView { DataContext = model };
        var window = new Window { Width = 900, Height = 640, Content = view };
        try
        {
            window.Show();
            window.UpdateLayout();
            Assert.True(model.SignedIn);
            Assert.False(model.CanDefer);
            Assert.False(model.CanDismiss);
            Assert.False(view.FindControl<Button>("LaterButton")!.IsVisible);
            Assert.False(view.FindControl<Button>("CancelButton")!.IsVisible);
        }
        finally
        {
            window.Close();
        }
        return Task.CompletedTask;
    });

    /// <summary>Проверяет fail-closed проверку IsModelInstalled при ответе без массива models или без installed: true.</summary>
    [Theory]
    [InlineData("""{"configured":true}""")]
    [InlineData("""{"models":[{"id":"qwen3-vl-4b"}]}""")]
    [InlineData("""{"models":[{"id":"qwen3-vl-4b","installed":false}]}""")]
    public async Task ModelInstallIsFailClosedWhenResponseOmitsInstalledFlag(string responseJson)
    {
        using var handler = new StaticJsonHandler(responseJson);
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        bool completed = false;
        using var model = new ModelInstallViewModel(false, api,
            new ModelInstallRequest("qwen3-vl-4b", "Qwen 3 VL 4B", 2, 2),
            () => completed = true,
            () => { });

        await model.StartInstallAsync();

        Assert.False(completed);
        Assert.True(model.IsError);
        Assert.True(model.CanRetry);
        Assert.Equal(model.Text.Failed, model.Message);
    }

    /// <summary>Возвращает фиксированный JSON для проверки fail-closed разбора ответа установки.</summary>
    private sealed class StaticJsonHandler(string json) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json")
            });
    }

    /// <summary>Проверяет блокировку навигации при входе, автопереход в обзор после установки и пропуск экрана для уже установленной модели.</summary>
    [Fact]
    public Task ModelInstallWhenSignedInLocksShellAndSkipsWhenAlreadyInstalled() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ModelInstallFlowHandler
            {
                Authenticated = true,
                Configured = true,
                Location = "server",
                Installed = false,
                HoldInstall = true
            };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var page = shell.FindControl<ContentControl>("Page")!;
                Assert.IsType<OverviewView>(page.Content);

                AvaloniaHeadlessFixture.Click(shell, "Settings");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var settingsView = Assert.IsType<ProcessingSettingsView>(page.Content);
                Assert.IsType<ProcessingSettingsViewModel>(settingsView.DataContext).Local = true;

                AvaloniaHeadlessFixture.Click(settingsView, "Save");
                await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
                var installView = Assert.IsType<ModelInstallView>(page.Content);

                Assert.False(shell.FindControl<StackPanel>("Side")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Home")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Back")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Settings")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Brand")!.IsEnabled);
                Assert.False(shell.FindControl<Button>("Health")!.IsEnabled);
                shell.Navigate(Route.Overview);
                Assert.Same(installView, page.Content);

                handler.ReleaseInstall();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.True(handler.Installed);
                Assert.IsType<OverviewView>(page.Content);
                Assert.True(shell.FindControl<StackPanel>("Side")!.IsEnabled);

                int installsBefore = handler.InstallCalls;
                AvaloniaHeadlessFixture.Click(shell, "Settings");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var reopened = Assert.IsType<ProcessingSettingsView>(page.Content);
                AvaloniaHeadlessFixture.Click(reopened, "Save");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal(installsBefore, handler.InstallCalls);
                Assert.IsType<OverviewView>(page.Content);
            }
            finally
            {
                handler.ReleaseInstall();
                shell.Close();
            }
        }));

    /// <summary>Показывает известные роли с заглавной подписью и сохраняет внутренний код без изменений.</summary>
    [Theory]
    [InlineData("superadmin", "Суперадмин", "Superadmin")]
    [InlineData("operator", "Оператор", "Operator")]
    [InlineData("auditor", "Аудитор", "Auditor")]
    [InlineData("admin", "Администратор", "Administrator")]
    [InlineData("administrator", "Администратор", "Administrator")]
    [InlineData(null, "Администратор", "Administrator")]
    [InlineData("", "Администратор", "Administrator")]
    [InlineData("custom", "Custom", "Custom")]
    public void KnownRolesUseCapitalizedCaptions(string? role, string russian, string english)
    {
        Assert.Equal(russian, Shell.RoleCaption(role, false));
        Assert.Equal(english, Shell.RoleCaption(role, true));
    }

    /// <summary>Показывает superadmin в шапке как Суперадмин и Superadmin после смены языка.</summary>
    [Fact]
    public Task ShellAccountShowsSuperadminCaption() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            Assert.True(LanguagePreference.Save(false));
            using var handler = new ShellHandler { Role = "superadmin" };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var account = shell.FindControl<TextBlock>("Account")!;
                Assert.Equal("Суперадмин", account.Text);

                AvaloniaHeadlessFixture.Click(shell, "Language");
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Equal("Superadmin", account.Text);
            }
            finally
            {
                shell.Close();
            }
        }));

    /// <summary>Проверяет отображение, удержание не меньше заданного времени и плавный уход стартовой заставки Shell.</summary>
    [Fact]
    public Task ShellSplashScreenHoldsMinimumDurationAndFadesOut() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, Configured = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler), TimeSpan.FromMilliseconds(220));
            try
            {
                var sw = System.Diagnostics.Stopwatch.StartNew();
                shell.Show();
                var splash = shell.FindControl<Border>("SplashOverlay")!;
                Assert.True(splash.IsVisible);

                await Task.Delay(70);
                Assert.True(splash.IsVisible);

                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                sw.Stop();
                Assert.True(sw.ElapsedMilliseconds >= 200, $"Заставка исчезла слишком быстро: {sw.ElapsedMilliseconds} мс.");
                Assert.False(splash.IsVisible);
                Assert.Equal(0, splash.Opacity);
                Assert.IsType<SignInView>(shell.FindControl<ContentControl>("Page")!.Content);
            }
            finally { shell.Close(); }
        }));

    /// <summary>Проверяет отсутствие верхнего ProgressBar в Shell и EnrollmentView, а также отсутствие текста Loading в Status.</summary>
    [Fact]
    public Task NoTopProgressBarOrLoadingStatusInShellAndEnrollment() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, Configured = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                shell.Show();
                var toastText = shell.FindControl<TextBlock>("ToastText")!;
                var toastBanner = shell.FindControl<Border>("ToastBanner")!;
                Assert.DoesNotContain("Загрузка", toastText.Text ?? "");
                Assert.DoesNotContain("Loading", toastText.Text ?? "");
                Assert.Equal(0, toastBanner.Opacity);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                Assert.Empty(shell.GetVisualDescendants().OfType<ProgressBar>());

                shell.Navigate(Route.Enrollment);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                var enrollment = Assert.IsType<EnrollmentView>(shell.FindControl<ContentControl>("Page")!.Content);
                Assert.Empty(enrollment.GetVisualDescendants().OfType<ProgressBar>());
            }
            finally { shell.Close(); }
        }));

    /// <summary>Проверяет единый глобальный верхний тост в Shell: отсутствие сдвига контента, перезапуск таймера и автоскрытие через 2,5 с.</summary>
    [Fact]
    public Task GlobalToastAppearsAtWindowTopWithoutLayoutShiftResetsTimerAndAutoHides() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new ShellHandler { Authenticated = false, Configured = true };
            var shell = new Shell(new LocalApi(12456, "test-secret", () => true, handler));
            try
            {
                Assert.Equal(TimeSpan.FromMilliseconds(2500), shell.ToastDuration);
                shell.ToastDuration = TimeSpan.FromMilliseconds(150);
                shell.ToastFadeDuration = TimeSpan.FromMilliseconds(35);
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();

                var toastBanner = shell.FindControl<Border>("ToastBanner")!;
                var toastText = shell.FindControl<TextBlock>("ToastText")!;
                var page = shell.FindControl<ContentControl>("Page")!;
                double pageY = page.TranslatePoint(new Point(0, 0), shell)!.Value.Y;

                var signIn = Assert.IsType<SignInView>(page.Content);
                var signInModel = Assert.IsType<SignInViewModel>(signIn.DataContext);
                var loginCard = signIn.FindControl<Border>("LoginCard")!;
                Assert.Null(signIn.FindControl<Border>("SignInError"));
                double loginY = loginCard.TranslatePoint(new Point(0, 0), shell)!.Value.Y;

                signInModel.Message = "Ошибка входа";
                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 1);
                shell.UpdateLayout();
                Assert.Equal("Ошибка входа", toastText.Text);
                Assert.Equal(1, toastBanner.Opacity, 2);
                Assert.True(toastBanner.IsHitTestVisible);
                Assert.Contains("error", toastBanner.Classes);
                Assert.Equal(pageY, page.TranslatePoint(new Point(0, 0), shell)!.Value.Y, 1);
                Assert.Equal(loginY, loginCard.TranslatePoint(new Point(0, 0), shell)!.Value.Y, 1);

                await Task.Delay(80);
                signInModel.Message = "Повторная ошибка";
                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 1);
                Assert.Equal("Повторная ошибка", toastText.Text);
                Assert.Equal(1, toastBanner.Opacity, 2);

                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 0);
                Assert.Equal(0, toastBanner.Opacity, 2);
                Assert.False(toastBanner.IsHitTestVisible);
                Assert.Equal("Повторная ошибка", signInModel.Message);

                shell.Navigate(Route.Enrollment);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();
                var enrollment = Assert.IsType<EnrollmentView>(page.Content);
                var enrollmentModel = Assert.IsType<EnrollmentViewModel>(enrollment.DataContext);
                var enrollmentCard = enrollment.FindControl<Border>("EnrollmentCard")!;
                Assert.Null(enrollment.FindControl<Border>("EnrollmentNotice"));
                double enrollmentY = enrollmentCard.TranslatePoint(new Point(0, 0), shell)!.Value.Y;

                enrollmentModel.Message = "Ошибка сертификата";
                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 1);
                shell.UpdateLayout();
                Assert.Equal("Ошибка сертификата", toastText.Text);
                Assert.Equal(1, toastBanner.Opacity, 2);
                Assert.Equal(enrollmentY, enrollmentCard.TranslatePoint(new Point(0, 0), shell)!.Value.Y, 1);

                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 0);
                Assert.Equal(0, toastBanner.Opacity, 2);
                Assert.False(toastBanner.IsHitTestVisible);

                shell.ToastFadeDuration = TimeSpan.FromMilliseconds(120);
                shell.ShowToast("Отменяемая ошибка", isError: true);
                shell.Navigate(Route.Login);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                await AvaloniaHeadlessFixture.WaitOpacityAsync(toastBanner, 0);
                Assert.Equal(0, toastBanner.Opacity, 2);
                Assert.False(toastBanner.IsHitTestVisible);
            }
            finally { shell.Close(); }
        }));

    /// <summary>Проверяет размещение кнопок и чекбокса в блоке HasPending в один ряд без переноса на RU и EN.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public Task EnrollmentPendingActionsStayOnSingleRow(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new AccessHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var model = new EnrollmentViewModel(english, api);
        var view = new EnrollmentView { DataContext = model };
        var window = new Window { Width = 1100, Height = 700, Content = view };
        try
        {
            window.Show();
            await model.RefreshAsync();
            await model.RequestAsync();
            window.UpdateLayout();

            var save = view.FindControl<Button>("SaveRequestButton")!;
            var copy = view.FindControl<Button>("CopyFingerprintButton")!;
            var replaceCheck = view.FindControl<CheckBox>("ReplaceCheckBox")!;
            var create = view.FindControl<Button>("ReplaceRequestButton")!;
            Control[] row = [save, copy, replaceCheck, create];
            Assert.All(row, control => Assert.True(control.IsEffectivelyVisible));

            double[] centersY = row.Select(c => c.TranslatePoint(new Point(0, c.Bounds.Height / 2), window)!.Value.Y).ToArray();
            Assert.True(centersY.Max() - centersY.Min() <= 4.0,
                $"Контролы ряда действий перенеслись на разные строки: {string.Join(", ", centersY.Select(y => y.ToString("F1")))}.");

            double saveRight = save.TranslatePoint(new Point(save.Bounds.Width, 0), window)!.Value.X;
            double copyLeft = copy.TranslatePoint(new Point(0, 0), window)!.Value.X;
            double copyRight = copy.TranslatePoint(new Point(copy.Bounds.Width, 0), window)!.Value.X;
            double checkLeft = replaceCheck.TranslatePoint(new Point(0, 0), window)!.Value.X;
            double checkRight = replaceCheck.TranslatePoint(new Point(replaceCheck.Bounds.Width, 0), window)!.Value.X;
            double createLeft = create.TranslatePoint(new Point(0, 0), window)!.Value.X;
            Assert.True(saveRight <= copyLeft + 1);
            Assert.True(copyRight <= checkLeft + 1);
            Assert.True(checkRight <= createLeft + 1);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет запрет букв, лимит в 6 цифр, реальную вставку из буфера и безопасное стирание в полях 2FA.</summary>
    [Fact]
    public Task SecondFactorRejectsLettersLimitsDigitsAndHandlesBackspace() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new AccessHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var login = new SignInViewModel(false, api, _ => Task.FromResult(false));
        var signIn = new SignInView { DataContext = login };
        var pairing = new PairingView { DataContext = login };
        var window = new Window { Width = 700, Height = 640 };
        try
        {
            window.Show();
            await login.PairAsync("fixture");
            foreach (var (host, box) in new (Control, TextBox)[]
            {
                (signIn, signIn.FindControl<SecondFactorView>("Factor")!.Code),
                (pairing, pairing.FirstFactor.Code)
            })
            {
                window.Content = host;
                window.UpdateLayout();
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.True(box.Focus());
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();

                Assert.Equal('●', box.PasswordChar);

                window.KeyTextInput("a");
                window.KeyTextInput("Ж");
                window.KeyTextInput("-");
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.True(string.IsNullOrEmpty(box.Text));

                window.KeyTextInput("1");
                window.KeyTextInput("2");
                window.KeyTextInput("a");
                window.KeyTextInput("3456");
                window.KeyTextInput("7");
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.Equal("123456", box.Text);

                box.Text = "123 456";
                Assert.Equal("123456", box.Text);
                box.Text = "123-456";
                Assert.Equal("123456", box.Text);
                box.Text = "12ab34";
                Assert.Equal("1234", box.Text);

                var clipboard = window.Clipboard ?? throw new InvalidOperationException("Буфер обмена недоступен.");
                await clipboard.SetTextAsync("abcdef");
                box.Clear();
                Assert.True(box.Focus());
                box.Paste();
                await WaitForOtpAsync(box, text => string.IsNullOrEmpty(text));
                Assert.True(string.IsNullOrEmpty(box.Text));

                await clipboard.SetTextAsync("12ab34xy");
                box.Clear();
                Assert.True(box.Focus());
                window.KeyPress(Key.V, RawInputModifiers.Control, PhysicalKey.V, "v");
                window.KeyRelease(Key.V, RawInputModifiers.Control, PhysicalKey.V, "v");
                await WaitForOtpAsync(box, text => text == "1234");
                Assert.Equal("1234", box.Text);

                await clipboard.SetTextAsync("xyz");
                box.Clear();
                Assert.True(box.Focus());
                box.Paste();
                await WaitForOtpAsync(box, text => string.IsNullOrEmpty(text));
                window.KeyPress(Key.Back, RawInputModifiers.None, PhysicalKey.Backspace, null);
                window.KeyRelease(Key.Back, RawInputModifiers.None, PhysicalKey.Backspace, null);
                window.KeyPress(Key.Delete, RawInputModifiers.None, PhysicalKey.Delete, null);
                window.KeyRelease(Key.Delete, RawInputModifiers.None, PhysicalKey.Delete, null);
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.True(string.IsNullOrEmpty(box.Text));

                box.Text = "1234";
                Assert.True(box.Focus());
                for (int i = 0; i < 6; i++)
                {
                    window.KeyPress(Key.Back, RawInputModifiers.None, PhysicalKey.Backspace, null);
                    window.KeyRelease(Key.Back, RawInputModifiers.None, PhysicalKey.Backspace, null);
                }
                Avalonia.Threading.Dispatcher.UIThread.RunJobs();
                Assert.True(string.IsNullOrEmpty(box.Text));
            }
        }
        finally { window.Close(); }
    });

    /// <summary>Ожидает завершения асинхронной вставки в поле 2FA.</summary>
    private static async Task WaitForOtpAsync(TextBox box, Func<string?, bool> ready)
    {
        for (int attempt = 0; attempt < 50; attempt++)
        {
            Avalonia.Threading.Dispatcher.UIThread.RunJobs();
            if (ready(box.Text)) return;
            await Task.Delay(10);
        }
        Assert.Fail($"Поле 2FA не достигло ожидаемого значения, сейчас '{box.Text}'.");
    }

    /// <summary>Проверяет SegmentStrip вместо ProgressBar в ModelInstallView, отступы и остановку таймера при закрытии окна.</summary>
    [Fact]
    public Task ModelInstallUsesSegmentStripWithSpacingAndStopsTimerOnClose() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ModelInstallFlowHandler { Authenticated = false, Configured = true, Installed = false, HoldInstall = true };
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var model = new ModelInstallViewModel(false, api,
            new ModelInstallRequest("qwen3-vl-4b", "Qwen 3 VL 4B", 2, 2), () => { }, () => { })
        {
            PollIntervalMs = 50
        };
        var view = new ModelInstallView { DataContext = model };
        var window = new Window { Width = 800, Height = 640, Content = view };
        SegmentStrip strip;
        try
        {
            window.Show();
            Task running = model.StartInstallAsync();
            await handler.InstallStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            window.UpdateLayout();

            Assert.Empty(view.GetVisualDescendants().OfType<ProgressBar>());
            strip = view.FindControl<SegmentStrip>("DownloadProgress")!;
            Assert.True(strip.Indeterminate);
            Assert.True(strip.AnimationActive);

            var determinate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            model.PropertyChanged += (_, _) =>
            {
                if (!model.Indeterminate && model.Progress >= 50) determinate.TrySetResult();
            };
            await determinate.Task.WaitAsync(TimeSpan.FromSeconds(5));
            window.UpdateLayout();
            Assert.False(strip.Indeterminate);
            Assert.Equal(50, strip.Level, 1);
            Assert.False(strip.AnimationActive);

            var header = view.FindControl<StackPanel>("InstallHeader")!;
            var stage = view.FindControl<TextBlock>("StageLabel")!;
            var progressSection = view.FindControl<StackPanel>("ProgressSection")!;
            var actions = view.FindControl<Grid>("InstallActions")!;
            double headerBottom = header.TranslatePoint(new Point(0, header.Bounds.Height), window)!.Value.Y;
            double stageTop = stage.TranslatePoint(new Point(0, 0), window)!.Value.Y;
            double stripBottom = progressSection.TranslatePoint(new Point(0, progressSection.Bounds.Height), window)!.Value.Y;
            double actionsTop = actions.TranslatePoint(new Point(0, 0), window)!.Value.Y;
            Assert.True(stageTop - headerBottom >= 18, $"Малый отступ над блоком загрузки: {stageTop - headerBottom:F1}.");
            Assert.True(actionsTop - stripBottom >= 18, $"Малый отступ под блоком загрузки: {actionsTop - stripBottom:F1}.");

            handler.ProgressFile = "";
            var backToIndeterminate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            model.PropertyChanged += (_, _) =>
            {
                if (model.Indeterminate) backToIndeterminate.TrySetResult();
            };
            await backToIndeterminate.Task.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(strip.AnimationActive);

            handler.ReleaseInstall();
            await running;
        }
        finally
        {
            handler.ReleaseInstall();
            window.Close();
        }
        Assert.False(strip.AnimationActive);
    });

    /// <summary>Сохраняет прозрачный фон плоской кнопки и её шаблонного ContentPresenter при отключении в светлой и тёмной темах.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public Task DisabledFlatButtonKeepsTransparentBackground(bool dark) => AvaloniaHeadlessFixture.RunAsync(() =>
    {
        var flatDirect = new Button { Content = "Brand", IsEnabled = false };
        flatDirect.Classes.Add("flat");
        var flatNested = new Button { Content = "MenuItem" };
        flatNested.Classes.Add("flat");
        var disabledContainer = new StackPanel { IsEnabled = false, Children = { flatNested } };
        var regularButton = new Button { Content = "Regular" };
        var regularDisabled = new Button { Content = "RegularDisabled", IsEnabled = false };
        var accentButton = new Button { Content = "Accent" };
        accentButton.Classes.Add("accent");

        var window = new Window
        {
            Width = 600,
            Height = 400,
            RequestedThemeVariant = dark ? ThemeVariant.Dark : ThemeVariant.Light,
            Content = new StackPanel
            {
                Children = { flatDirect, disabledContainer, regularButton, regularDisabled, accentButton }
            }
        };
        try
        {
            window.Show();
            window.UpdateLayout();

            foreach (var flat in new[] { flatDirect, flatNested })
            {
                Assert.False(flat.IsEffectivelyEnabled);
                var buttonBrush = Assert.IsAssignableFrom<ISolidColorBrush>(flat.Background);
                Assert.Equal(Colors.Transparent, buttonBrush.Color);
                Assert.Equal(0.55, flat.Opacity, 2);

                var presenter = flat.GetVisualDescendants()
                    .OfType<ContentPresenter>()
                    .Single(p => p.Name == "PART_ContentPresenter");
                var presenterBrush = Assert.IsAssignableFrom<ISolidColorBrush>(presenter.Background);
                Assert.Equal(Colors.Transparent, presenterBrush.Color);
            }

            foreach (var button in new[] { regularButton, accentButton })
            {
                var presenter = button.GetVisualDescendants()
                    .OfType<ContentPresenter>()
                    .Single(p => p.Name == "PART_ContentPresenter");
                var presenterBrush = Assert.IsAssignableFrom<ISolidColorBrush>(presenter.Background);
                Assert.True(presenterBrush.Color.A > 0);
            }

            var regularDisabledPresenter = regularDisabled.GetVisualDescendants()
                .OfType<ContentPresenter>()
                .Single(p => p.Name == "PART_ContentPresenter");
            Assert.NotEqual(Colors.Transparent, Assert.IsAssignableFrom<ISolidColorBrush>(regularDisabledPresenter.Background).Color);
        }
        finally
        {
            window.Close();
        }
        return Task.CompletedTask;
    });

    /// <summary>Имитирует локальный API для сквозного потока диагностики, сохранения и установки модели Qwen.</summary>
    private sealed class ModelInstallFlowHandler : HttpMessageHandler
    {
        internal bool Authenticated { get; init; }
        internal bool Configured { get; set; }
        internal bool Installed { get; set; }
        internal bool HoldInstall { get; set; }
        internal bool HoldSave { get; set; }
        internal bool HoldCancel { get; set; }
        internal bool FailNextInstall { get; set; }
        internal string ProgressFile { get; set; } = "qwen.gguf";
        internal int InstallCalls { get; private set; }
        internal int CancelCalls { get; private set; }
        internal TaskCompletionSource InstallStarted { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource SaveStarted { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        internal TaskCompletionSource CancelStarted { get; private set; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource<bool>? installGate;
        private TaskCompletionSource? saveGate;
        private TaskCompletionSource<bool>? cancelGate;
        internal string Location { get; set; } = "local";
        private string model = "qwen3-vl-4b";

        internal void ReleaseInstall() => installGate?.TrySetResult(false);
        internal void ReleaseSave() => saveGate?.TrySetResult();
        internal void ReleaseCancel(bool cancelled = true) => cancelGate?.TrySetResult(cancelled);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string route = request.RequestUri!.AbsolutePath;
            if (route == "/ipc/events")
            {
                await Task.Delay(Timeout.Infinite, token);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
            if (route == "/ipc/state")
            {
                return Ok(new
                {
                    authenticated = Authenticated,
                    instance_id = "test",
                    session_id = Authenticated ? "session" : "anon",
                    sequence = 1,
                    updated_at = "2026-12-01T00:00:00Z",
                    jobs = Array.Empty<object>()
                });
            }
            if (route == "/api/local/workstation/progress")
                return Ok(new { file = ProgressFile, received = 1048576, total = 2097152 });
            if (route == "/api/local/workstation/cancel")
            {
                CancelCalls++;
                if (HoldCancel)
                {
                    cancelGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                    CancelStarted.TrySetResult();
                    bool cancelled = await cancelGate.Task.WaitAsync(token);
                    if (cancelled) installGate?.TrySetResult(true);
                    return Ok(new { cancelled, model });
                }
                installGate?.TrySetResult(true);
                return Ok(new { cancelled = true, model });
            }
            if (route == "/api/local/documents/processing-limit")
            {
                return Ok(new { limits = new { server = new { unit = "files", min = 1, max = 32, value = 4, editable = true } } });
            }
            if (route == "/api/local/workstation" && request.Method == HttpMethod.Post)
            {
                var body = await request.Content!.ReadFromJsonAsync<JsonElement>(token);
                string action = body.GetProperty("action").GetString()!;
                if (action == "save")
                {
                    if (HoldSave)
                    {
                        saveGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                        SaveStarted.TrySetResult();
                        await saveGate.Task.WaitAsync(token);
                    }
                    Configured = true;
                    Location = body.GetProperty("location").GetString()!;
                    model = body.GetProperty("model").GetString()!;
                }
                else if (action == "install")
                {
                    InstallCalls++;
                    if (FailNextInstall)
                        return new HttpResponseMessage(HttpStatusCode.InternalServerError)
                        {
                            Content = JsonContent.Create(new { detail = "download failed" })
                        };
                    if (HoldInstall)
                    {
                        installGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
                        InstallStarted.TrySetResult();
                        bool cancelled = await installGate.Task.WaitAsync(token);
                        if (cancelled) return new HttpResponseMessage(HttpStatusCode.Conflict);
                    }
                    Installed = true;
                }
            }
            if (route == "/api/local/workstation")
                return Ok(StationPayload());
            if (route == "/api/local/monitoring")
                return Ok(new { stale = false, captured_at = "2026-12-01T00:00:00Z" });
            if (route == "/api/local/agent-requests")
                return Ok(Array.Empty<object>());
            if (route == "/api/local/audit/logs")
                return Ok(new { items = Array.Empty<object>() });
            if (route == "/api/local/auth/mtls/status")
                return Ok(new { active = true, supported = true });
            return Ok(new { status = "ok" });
        }

        private object StationPayload()
        {
            var count = new { unit = "files", min = 1, max = 32, value = 2, editable = true };
            return new
            {
                configured = Configured,
                effective_location = Location,
                effective_model = model,
                recommended_location = Location,
                message = "",
                cores = 8,
                threads = 16,
                cpu = "CPU",
                sample_seconds = .015,
                ram_total = 16L << 30,
                ram_available = 10L << 30,
                disk_free = 50L << 30,
                disk_total = 100L << 30,
                limits = new { local = count, transfer = count },
                models = new[] { "qwen3-vl-2b", "qwen3-vl-4b", "qwen3-vl-8b-thinking" }.Select(id => new
                {
                    id,
                    name = id,
                    compatible = true,
                    installed = Installed,
                    size_bytes = 2097152L,
                    cancellable = false,
                    actions_local = new[] { Installed ? "verify" : "install" },
                    actions_server = Array.Empty<string>()
                })
            };
        }

        private static HttpResponseMessage Ok(object body) =>
            new(HttpStatusCode.OK) { Content = JsonContent.Create(body) };
    }
}
