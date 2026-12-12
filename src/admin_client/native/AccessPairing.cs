using System.IO;
using System.Xml;
using System.Xml.Linq;

namespace FinancialAdmin;

/// <summary>Привязывает приложение одноразовых паролей к учётной записи администратора.</summary>
public sealed partial class MainWindow
{
    /// <summary>Запрашивает QR-код и проверяет первый TOTP штатным входом.</summary>
    private Task PairAsync(LoginInputs input)
    {
        if (_signingIn) return Task.CompletedTask;
        var content = new StackPanel();
        var status = LabelText("", 13, "Error");
        status.Visibility = Visibility.Collapsed;
        var dialog = Dialog(T("Настройка 2FA", "Set up 2FA"), Stack(status, content), 480);
        var password = new PasswordBox { Password = input.Password.Password };
        var getCode = Btn(T("Получить QR-код", "Get QR code"), RequestAsync, true);
        getCode.IsDefault = true;
        content.Children.Add(Stack(PasswordField(password), getCode));
        dialog.Closing += (_, args) => args.Cancel = !content.IsEnabled;
        dialog.Loaded += async (_, _) =>
        {
            if (!string.IsNullOrWhiteSpace(password.Password)) await RequestAsync();
            else password.Focus();
        };
        dialog.ShowDialog();
        password.Clear();
        content.Children.Clear();
        return Task.CompletedTask;

        /// <summary>Отображает ошибку без вывода деталей ответа, содержащего параметры привязки.</summary>
        void Fail(string message)
        {
            status.Foreground = Ink("Error");
            status.Text = message;
            status.Visibility = Visibility.Visible;
        }

        /// <summary>Предлагает повторный ввод пароля после неудачной попытки.</summary>
        async Task RequestAsync()
        {
            if (string.IsNullOrWhiteSpace(password.Password))
            {
                Fail(T("Введи пароль администратора.", "Enter the administrator password."));
                return;
            }
            content.IsEnabled = false;
            status.Foreground = Ink("Muted");
            status.Text = T("Получение параметров 2FA…", "Fetching 2FA settings…");
            status.Visibility = Visibility.Visible;
            try
            {
                var data = await Api.PostAsync("/api/local/auth/2fa/pair", new
                {
                    server_url = ServerUrl, username = "admin", password = password.Password.Trim()
                });
                var verification = PairConfirmation(data, VerifyAsync);
                input.Password.Password = password.Password;
                status.Visibility = Visibility.Collapsed;
                content.Children.Clear();
                content.Children.Add(verification);
            }
            catch (SignInException error) { Fail(error.Message); }
            catch (ApiException error)
            {
                if (error.Status == 403 || error.Message.Contains("already enrolled"))
                    Fail(T("2FA уже настроена. Введи код при входе.", "2FA is already set up. Sign in with your code."));
                else if (error.Status == 429 || error.Message.Contains("Too many"))
                    Fail(T("Слишком много попыток. Повтори позже.", "Too many attempts. Please try again later."));
                else Fail(T("Не удалось получить QR-код. Проверь пароль.", "Could not get QR code. Check your password."));
            }
            catch (Exception error) when (error is InvalidOperationException or KeyNotFoundException
                or HttpRequestException or IOException or OperationCanceledException or JsonException)
            {
                Fail(T("Локальный сервис недоступен. Повтори попытку.", "Local service unavailable. Try again."));
            }
            finally { content.IsEnabled = true; }
        }

        /// <summary>Закрывает диалог только после подтверждения входа.</summary>
        async Task VerifyAsync(string code)
        {
            content.IsEnabled = false;
            status.Visibility = Visibility.Collapsed;
            try
            {
                await SignInAsync(input, code);
                content.IsEnabled = true;
                dialog.Close();
            }
            catch (SignInException error) { Fail(error.Message); }
            finally { content.IsEnabled = true; }
        }
    }

    /// <summary>Выводит QR-код, резервный ключ и поле подтверждения.</summary>
    private FrameworkElement PairConfirmation(JsonElement data, Func<string, Task> verify)
    {
        string secret = data.GetProperty("secret").GetString() ?? throw new InvalidOperationException();
        var code = CodeBox();
        var submit = Btn(T("Подтвердить код и войти", "Verify code and sign in"), () => verify(code.Text), true);
        submit.IsDefault = true;
        submit.IsEnabled = false;
        code.TextChanged += (_, _) => submit.IsEnabled = code.Text.Length == 6;
        code.Loaded += (_, _) => code.Focus();
        var qr = DrawQr(data.GetProperty("qr_svg").GetString());
        return Stack(
            qr is not null
                ? Stack(LabelText(T("Отсканируй QR-код в приложении-аутентификаторе.",
                    "Scan this code in your authenticator app."), 14, "Muted"), qr)
                : LabelText(data.GetProperty("provisioning_uri").GetString() ?? "", 13, "Muted"),
            LabelText(T("Ключ для ручного ввода", "Manual setup key"), 13, "Muted"),
            LabelText(secret, 16, "Text", true),
            CopyAccessValue(T("Скопировать ключ", "Copy key"), secret),
            AccessField(T("Код из приложения", "Authenticator code"), code), submit);
    }

    /// <summary>Показывает подтверждение копирования только при успешной записи в буфер обмена.</summary>
    private Button CopyAccessValue(string caption, string value)
    {
        var copy = new Button { Content = caption };
        copy.Click += async (_, _) =>
        {
            copy.IsEnabled = false;
            try
            {
                Clipboard.SetText(value);
                copy.Content = T("Скопировано", "Copied");
            }
            catch (System.Runtime.InteropServices.ExternalException)
            {
                copy.Content = T("Буфер недоступен", "Clipboard unavailable");
            }
            await Task.Delay(2000);
            copy.Content = caption;
            copy.IsEnabled = true;
        };
        return copy;
    }

    /// <summary>Читает только контур SvgPathImage без загрузки внешних ресурсов или разметки XAML.</summary>
    private static Image? DrawQr(string? svg)
    {
        if (string.IsNullOrWhiteSpace(svg) || svg.Length > 512_000) return null;
        try
        {
            using var reader = XmlReader.Create(new StringReader(svg),
                new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
            var root = XElement.Load(reader);
            string? path = root.Element(root.Name.Namespace + "path")?.Attribute("d")?.Value;
            if (path is null || root.Attribute("viewBox") is not { } viewBox) return null;
            Rect bounds = Rect.Parse(viewBox.Value);
            if (bounds.X != 0 || bounds.Y != 0 || bounds.Width != bounds.Height ||
                bounds.Width is not (> 0 and <= 512)) return null;
            var drawing = new DrawingGroup();
            using (var context = drawing.Open())
            {
                context.DrawRectangle(Brushes.White, null, bounds);
                context.DrawGeometry(Brushes.Black, null, Geometry.Parse(path));
            }
            var image = new Image { Source = new DrawingImage(drawing), Width = 220, Height = 220 };
            RenderOptions.SetEdgeMode(image, EdgeMode.Aliased);
            return image;
        }
        catch (Exception error) when (error is XmlException or FormatException or ArgumentException
            or OverflowException or InvalidOperationException)
        {
            return null;
        }
    }
}
