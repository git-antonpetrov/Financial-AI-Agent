using System.Windows.Automation;
using System.IO;

namespace FinancialAdmin;

/// <summary>Выполняет вход через локальный API, не получая токены серверной сессии.</summary>
public sealed partial class MainWindow
{
    private const string ServerUrl = "https://admin.finance-ai.site";
    private bool _certificateInstalled;
    private bool _signingIn;
    private WeakReference<LoginInputs>? _lastInput;

    /// <summary>Объединяет поля текущей формы для переноса ввода при смене языка.</summary>
    private sealed record LoginInputs(PasswordBox Password, TextBox Code, int Session);

    /// <summary>Отделяет локализованные сообщения входа от внутренних ошибок транспорта и JSON.</summary>
    private sealed class SignInException(string message) : Exception(message);

    /// <summary>Создаёт форму входа с необязательным одноразовым кодом.</summary>
    private FrameworkElement AccessPage()
    {
        var input = new LoginInputs(new PasswordBox(), CodeBox(), SessionId);
        if (_lastInput is not null && _lastInput.TryGetTarget(out var previous) && previous.Session == SessionId)
        {
            input.Password.Password = previous.Password.Password;
            input.Code.Text = previous.Code.Text;
            previous.Password.Clear();
            previous.Code.Clear();
        }
        _lastInput = new(input);

        var status = LabelText("", 13, "Error");
        status.Visibility = Visibility.Collapsed;
        var container = new StackPanel();
        var submit = Btn(T("Подключиться", "Connect"), SubmitAsync, true);
        submit.IsDefault = true;
        submit.Height = 42;
        var pair = Btn(T("Настроить 2FA", "Set up 2FA"), () => PairAsync(input));
        var certificate = Btn(T("Сертификат устройства", "Device certificate"), ShowEnrollmentAsync);
        var actions = new Grid
        {
            ColumnDefinitions = { new() { Width = new GridLength(2, GridUnitType.Star) },
                                  new() { Width = new GridLength(3, GridUnitType.Star) } },
            Children = { pair, certificate }
        };
        Grid.SetColumn(certificate, 1);
        pair.Margin = new Thickness(0, 0, 8, 0);
        var fields = Stack(
            LabelText(T("Вход администратора", "Administrator sign-in"), 25, "Text", true),
            PasswordField(input.Password),
            AccessField(T("Код 2FA", "2FA code"), input.Code),
            submit, actions);
        if (_certificateInstalled)
        {
            status.Foreground = Ink("Accent");
            status.Text = T("Сертификат установлен. Войди снова.", "Certificate installed. Please sign in again.");
            status.Visibility = Visibility.Visible;
        }
        status.Margin = new Thickness(0, 12, 0, 0);
        fields.Children.Add(status);
        container.Children.Add(fields);
        var card = Card(container);
        card.Width = 428;
        card.HorizontalAlignment = HorizontalAlignment.Center;
        card.Loaded += (_, _) => input.Password.Focus();
        return card;

        /// <summary>Блокирует повторную отправку до завершения аутентификации.</summary>
        async Task SubmitAsync()
        {
            if (_signingIn) return;
            status.Visibility = Visibility.Visible;
            status.Foreground = Ink("Muted");
            status.Text = T("Соединение…", "Connecting…");
            container.IsEnabled = false;
            try
            {
                await SignInAsync(input, input.Code.Text);
            }
            catch (SignInException error)
            {
                status.Foreground = Ink("Error");
                status.Text = error.Message;
                status.Visibility = Visibility.Visible;
            }
            finally
            {
                container.IsEnabled = true;
            }
        }
    }

    /// <summary>Связывает подпись и поле для средств доступности.</summary>
    private static StackPanel AccessField(string caption, Control field, UIElement? container = null)
    {
        AutomationProperties.SetName(field, caption);
        field.Height = 40;
        var label = LabelText(caption, 13, "Muted");
        label.Margin = new Thickness(0, 0, 0, 6);
        return new StackPanel { Children = { label, container ?? field } };
    }

    /// <summary>Разрешает ввод и вставку не более шести десятичных цифр.</summary>
    private static TextBox CodeBox()
    {
        var code = new TextBox { IsUndoEnabled = false, FontFamily = new FontFamily("Consolas"), FontSize = 17 };
        code.TextChanged += (_, _) =>
        {
            string digits = new(code.Text.Where(char.IsAsciiDigit).Take(6).ToArray());
            if (digits == code.Text) return;
            code.Text = digits;
            code.CaretIndex = digits.Length;
        };
        return code;
    }

    /// <summary>Показывает открытый пароль только по запросу и очищает временное поле при скрытии.</summary>
    private StackPanel PasswordField(PasswordBox password)
    {
        string caption = T("Пароль", "Password");
        var plain = new TextBox { Visibility = Visibility.Collapsed, IsUndoEnabled = false, Height = 40 };
        AutomationProperties.SetName(plain, caption);
        plain.TextChanged += (_, _) =>
        {
            if (plain.Visibility == Visibility.Visible) password.Password = plain.Text;
        };
        password.PasswordChanged += (_, _) =>
        {
            if (plain.Visibility == Visibility.Visible && plain.Text != password.Password)
                plain.Text = password.Password;
        };
        var reveal = new Button
        {
            FontFamily = new FontFamily("Segoe Fluent Icons, Segoe MDL2 Assets"),
            Content = "\uE7B3", Width = 40, Height = 40, Padding = new Thickness(0),
            Margin = new Thickness(8, 0, 0, 0), ToolTip = T("Показать пароль", "Show password")
        };
        AutomationProperties.SetName(reveal, (string)reveal.ToolTip);
        reveal.Click += (_, _) =>
        {
            bool show = plain.Visibility != Visibility.Visible;
            plain.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
            password.Visibility = show ? Visibility.Collapsed : Visibility.Visible;
            plain.Text = show ? password.Password : "";
            reveal.Content = show ? "\uED1A" : "\uE7B3";
            reveal.ToolTip = show ? T("Скрыть пароль", "Hide password") : T("Показать пароль", "Show password");
            AutomationProperties.SetName(reveal, (string)reveal.ToolTip);
            if (show)
            {
                plain.Focus();
                plain.CaretIndex = plain.Text.Length;
            }
            else password.Focus();
        };
        plain.Unloaded += (_, _) =>
        {
            plain.Visibility = Visibility.Collapsed;
            plain.Clear();
        };
        DockPanel.SetDock(reveal, Dock.Right);
        var pane = new DockPanel { Children = { reveal, new Grid { Children = { password, plain } } } };
        return AccessField(caption, password, pane);
    }

    /// <summary>Передаёт учётные данные через API и завершает вход после подтверждения сервера.</summary>
    private async Task SignInAsync(LoginInputs input, string code)
    {
        if (string.IsNullOrWhiteSpace(input.Password.Password))
            throw new SignInException(T("Введи пароль.", "Enter your password."));
        if (_signingIn) throw new SignInException(T("Вход уже выполняется.", "Sign-in in progress."));
        _signingIn = true;
        try
        {
            var response = await Api.PostAsync("/api/local/auth/login", new
            {
                server_url = ServerUrl, username = "admin", password = input.Password.Password, otp_code = code
            });
            if (response.GetProperty("status").GetString() != "ok")
                throw new SignInException(T("Сервер не подтвердил вход.", "Sign-in was not confirmed."));
            _lastInput = null;
            _certificateInstalled = false;
            input.Password.Clear();
            input.Code.Clear();
            var state = await Api.SnapshotAsync();
            if (closed || input.Session != SessionId) return;
            if (!state.Authenticated) throw new SignInException(T("Сеанс завершён.", "Session ended."));
            Subscribe(state);
        }
        catch (ApiException error)
        {
            string message = (error.Code ?? error.Message) switch
            {
                "errorEmptyOtp" or "2FA code required" => T("Для входа нужен код 2FA.", "A 2FA code is required."),
                "errorBadOtp" or "Invalid 2FA TOTP code" => T("Неверный код 2FA.", "Invalid 2FA code."),
                "errorOtpReused" => T("Код уже использован. Подожди 30 секунд.", "Code already used. Wait 30 seconds."),
                _ => T("Неверный пароль или ошибка сервера.", "Invalid password or server error.")
            };
            throw new SignInException(message);
        }
        catch (Exception error) when (error is IOException or OperationCanceledException or HttpRequestException
            or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            throw new SignInException(T("Локальный сервис недоступен. Повтори вход.", "Local service unavailable. Try again."));
        }
        finally { _signingIn = false; }
    }
}
