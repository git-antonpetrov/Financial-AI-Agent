using Microsoft.Win32;
using System.Globalization;
using System.IO;
using System.Windows.Threading;

namespace FinancialAdmin;

/// <summary>Управляет запросами Windows и продлением действующего сертификата через sidecar.</summary>
public sealed partial class MainWindow
{
    private const string EnrollmentRoute = "/api/local/security/enrollment";
    private const int MaxCertificateBytes = 32 * 1024;
    private readonly DispatcherTimer _renewal = new();
    private int _retryMinutes = 1;
    private Task<string>? _renewalInProgress;
    private event Func<Task>? CertificateRenewed;

    /// <summary>Снимает отложенную проверку и разрывает связь с завершённой сессией.</summary>
    private void StopRenewal()
    {
        _renewal.Stop();
        _renewal.Tick -= OnRenewalTick;
        _renewalInProgress = null;
        _retryMinutes = 1;
        SetWarning("");
    }

    /// <summary>Запускает очередную проверку, следующую назначает после ответа.</summary>
    private async void OnRenewalTick(object? sender, EventArgs args) => await CheckRenewalAsync();

    /// <summary>Объединяет автоматическую проверку и ручное продление в один запрос.</summary>
    private async Task<string> CheckRenewalAsync()
    {
        if (!Authenticated) return "sign_in";
        if (_renewalInProgress is not null) return await _renewalInProgress;
        _renewal.Stop();
        _renewal.Tick -= OnRenewalTick;
        int session = SessionId;
        _renewalInProgress = RenewAsync();
        string outcome = await _renewalInProgress;
        if (session != SessionId || !Authenticated) return "sign_in";
        _renewalInProgress = null;
        if (outcome == "sign_in")
        {
            SetWarning(T("Для продления сертификата войди снова.", "Sign in again to renew your certificate."), LogoutAsync);
            return outcome;
        }
        if (outcome == "failed")
        {
            SetWarning(T("Не удалось продлить сертификат устройства.", "Device certificate renewal failed."), ShowEnrollmentAsync);
            _renewal.Interval = TimeSpan.FromMinutes(_retryMinutes);
            _retryMinutes = Math.Min(_retryMinutes * 2, 60);
        }
        else
        {
            SetWarning("");
            _renewal.Interval = TimeSpan.FromHours(1);
            _retryMinutes = 1;
        }
        _renewal.Tick += OnRenewalTick;
        _renewal.Start();
        if (outcome == "renewed" && CertificateRenewed is { } refresh) await refresh();
        return outcome;
    }

    /// <summary>Различает истечение сессии и временный отказ обновления сертификата.</summary>
    private async Task<string> RenewAsync()
    {
        try
        {
            var response = await Api.PostAsync(EnrollmentRoute + "/renew");
            return response.GetProperty("status").GetString() switch
            {
                "renewed" => "renewed",
                "not_due" => "not_due",
                _ => "failed"
            };
        }
        catch (ApiException error) when (error.Status == 401) { return "sign_in"; }
        catch (Exception error) when (IsEnrollmentFailure(error)) { return "failed"; }
    }

    /// <summary>Распознаёт ошибки транспорта, локальных файлов и формата данных.</summary>
    private static bool IsEnrollmentFailure(Exception error) =>
        error is ApiException or IOException or HttpRequestException or OperationCanceledException
            or InvalidOperationException or UnauthorizedAccessException or KeyNotFoundException or JsonException;

    /// <summary>Показывает текущий сертификат, создание или продолжение запроса и установку ответа.</summary>
    private async Task ShowEnrollmentAsync()
    {
        if (_signingIn) return;
        var pane = new StackPanel();
        var notice = LabelText("", 14, "Muted");
        var dialog = Dialog(T("Сертификат устройства", "Device certificate"), Stack(
            LabelText(T("Сертификат устройства", "Device certificate"), 26),
            LabelText(T("Проверь срок действия или создай запрос на выпуск.", "Check the expiration date or request a certificate."), 15, "Muted"),
            notice, pane));
        bool recovering = false;
        bool installed = false;
        bool renewed = false;
        int revision = 0;
        string errorText = T("Не удалось выполнить операцию с сертификатом.", "The certificate operation failed.");
        string signIn = T("Для продления войди с паролем и кодом 2FA.", "Sign in with your password and 2FA code to renew.");
        dialog.Closing += (_, args) => args.Cancel = !pane.IsEnabled;
        dialog.Loaded += async (_, _) => await RefreshAsync();
        CertificateRenewed += OnRenewedAsync;
        try { dialog.ShowDialog(); }
        finally { CertificateRenewed -= OnRenewedAsync; }
        if (installed)
        {
            _certificateInstalled = true;
            _lastInput = null;
            if (Authenticated) await LogoutAsync();
            else Render();
        }

        /// <summary>Сериализует операции над состоянием диалога и сохраняет старую форму при отказе.</summary>
        async Task RunAsync(Func<Task> action)
        {
            int current = ++revision;
            pane.IsEnabled = false;
            notice.Visibility = Visibility.Visible;
            notice.Foreground = Ink("Muted");
            notice.Text = T("Выполнение…", "Working…");
            try
            {
                await action();
                if (current != revision) return;
                notice.Visibility = renewed ? Visibility.Visible : Visibility.Collapsed;
                notice.Foreground = Ink("Accent");
                notice.Text = T("Сертификат устройства обновлён.", "Device certificate renewed.");
            }
            catch (Exception error) when (IsEnrollmentFailure(error))
            {
                if (current != revision) return;
                notice.Foreground = Ink("Error");
                notice.Text = error switch
                {
                    ApiException { Status: 422 } => error.Message,
                    HttpRequestException or OperationCanceledException =>
                        T("Локальный сервис недоступен. Повтори попытку.", "Local service unavailable. Try again."),
                    _ => errorText
                };
            }
            finally { if (current == revision) pane.IsEnabled = true; }
            if (installed) dialog.Close();
        }

        /// <summary>Читает состояние с учётом возможной фоновой смены сертификата.</summary>
        Task RefreshAsync() => RunAsync(async () =>
        {
            int current = revision;
            var state = await Api.GetAsync(EnrollmentRoute);
            if (current != revision) return;
            var details = new List<UIElement>();
            bool active = state.GetProperty("active").GetBoolean();
            bool due = state.TryGetProperty("renewal_due", out var renewalDue) && renewalDue.GetBoolean();
            if (!state.GetProperty("supported").GetBoolean())
                details.Add(LabelText(T("Подключение доступно в Windows.", "Enrollment is available on Windows.")));
            else
            {
                if (active && state.TryGetProperty("expires_at", out var expires) &&
                    DateTimeOffset.TryParse(expires.GetString(), out var date))
                {
                    var local = date.ToLocalTime().ToString("g", CultureInfo.GetCultureInfo(English ? "en" : "ru"));
                    details.Add(LabelText(T($"Сертификат действует до {local}", $"Certificate expires {local}"), 16));
                }
                if (active && due && Authenticated)
                    details.Add(Btn(T("Обновить сертификат", "Renew certificate"), ManualRenewalAsync, true));
                if (active && !Authenticated && !recovering)
                {
                    if (due) details.Add(LabelText(signIn, 14, "Muted"));
                    details.Add(Btn(T("Восстановить доступ новым запросом", "Recover access with a new request"), () =>
                    {
                        recovering = true;
                        return RefreshAsync();
                    }));
                }
                if (!active || (recovering && !Authenticated))
                {
                    if (state.TryGetProperty("pending", out var pending) && pending.ValueKind == JsonValueKind.Object)
                        details.Add(PendingRequest(pending));
                    else
                        details.Add(Btn(T("Создать запрос на сертификат", "Create a certificate request"),
                            () => CreateRequestAsync(false), true));
                }
            }
            pane.Children.Clear();
            pane.Children.Add(Stack(details.ToArray()));
        });

        /// <summary>Обновляет дату окончания действия после автоматического или ручного продления.</summary>
        Task OnRenewedAsync()
        {
            renewed = true;
            return RefreshAsync();
        }

        /// <summary>Показывает результат ручного продления даже при истёкшей сессии.</summary>
        async Task ManualRenewalAsync()
        {
            string result = await CheckRenewalAsync();
            if (result == "not_due") await RefreshAsync();
            if (result is "sign_in" or "failed")
            {
                notice.Visibility = Visibility.Visible;
                notice.Foreground = Ink("Error");
                notice.Text = result == "sign_in" ? signIn : errorText;
            }
        }

        /// <summary>Передаёт явный признак замены только при повторном выпуске запроса.</summary>
        Task CreateRequestAsync(bool replace) => RunAsync(async () =>
        {
            var pending = await Api.PostAsync(EnrollmentRoute + "/request" + (replace ? "?replace_pending=true" : ""));
            var next = PendingRequest(pending);
            pane.Children.Clear();
            pane.Children.Add(next);
        });

        /// <summary>Привязывает выбранный PEM к идентификатору видимого запроса.</summary>
        FrameworkElement PendingRequest(JsonElement pending)
        {
            string id = pending.GetProperty("request_id").GetString() ?? throw new InvalidOperationException();
            string fingerprint = pending.GetProperty("csr_sha256").GetString() ?? throw new InvalidOperationException();
            string pem = pending.GetProperty("csr_pem").GetString() ?? throw new InvalidOperationException();
            var file = LabelText("", 13, "Muted");
            file.Visibility = Visibility.Collapsed;
            string selected = "";
            var install = Btn(T("Установить сертификат", "Install certificate"), () => RunAsync(async () =>
            {
                using var stream = File.OpenRead(selected);
                if (stream.Length > MaxCertificateBytes)
                    throw new IOException();
                using var reader = new StreamReader(stream);
                await Api.PostAsync(EnrollmentRoute + "/install",
                    new { request_id = id, certificate_pem = await reader.ReadToEndAsync() });
                installed = true;
            }), true);
            install.Visibility = Visibility.Collapsed;
            var select = Btn(T("Выбрать выданный сертификат PEM", "Select the issued PEM certificate"), () =>
            {
                var picker = new OpenFileDialog { Filter = "PEM (*.cer, *.crt, *.pem)|*.cer;*.crt;*.pem" };
                if (picker.ShowDialog(dialog) != true) return Task.CompletedTask;
                selected = picker.FileName;
                bool large = new FileInfo(selected).Length > MaxCertificateBytes;
                file.Visibility = Visibility.Visible;
                file.Text = large ? T("Размер файла превышает 32 КБ.", "The file exceeds 32 KB.") : picker.SafeFileName;
                file.Foreground = Ink(large ? "Error" : "Muted");
                install.Visibility = large ? Visibility.Collapsed : Visibility.Visible;
                return Task.CompletedTask;
            });
            return Stack(
                LabelText(T("Запрос ожидает подтверждения", "Request awaiting approval"), 17, "Text", true),
                LabelText(T("Передай запрос оператору сервера и сверь отпечаток SHA-256 через доверенный SSH.",
                    "Send the request to the server operator and compare its SHA-256 fingerprint over trusted SSH."), 14, "Muted"),
                new TextBox { Text = fingerprint, IsReadOnly = true, TextWrapping = TextWrapping.Wrap, FontFamily = new("Consolas") },
                Row(Btn(T("Сохранить запрос", "Save request"), () => RunAsync(async () =>
                {
                    var saver = new SaveFileDialog { FileName = "admin-device.req", Filter = "PKCS#10 (*.req)|*.req" };
                    if (saver.ShowDialog(dialog) == true) await File.WriteAllTextAsync(saver.FileName, pem);
                })), CopyAccessValue(T("Скопировать отпечаток", "Copy fingerprint"), fingerprint)),
                Btn(T("Создать новый запрос", "Create a new request"), () => CreateRequestAsync(true)),
                select, file, install);
        }
    }
}
