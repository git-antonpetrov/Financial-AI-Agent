namespace FinancialAdmin.Desktop;

/// <summary>Подтверждает вход по снимку сеанса, не сохраняя пароль и код.</summary>
internal sealed class SignInViewModel(bool english, LocalApi api, Func<object, Task<bool>> login)
    : PageViewModel(english, api)
{
    public DesktopText Text => DesktopText.For(English);
    public PairingViewModel Pairing { get; } = new(english);

    private const string ServerUrl = "https://admin.finance-ai.site";
    private const string Username = "admin";

    /// <summary>Проверяет наличие пароля перед запросом.</summary>
    private bool Valid(string? password)
    {
        if (!string.IsNullOrWhiteSpace(password)) return true;
        Message = Text.PasswordRequired;
        return false;
    }

    /// <summary>При проверке первого кода сохраняет параметры привязки до успеха или ухода со страницы.</summary>
    internal Task LoginAsync(string? password, string? otp, bool verifying = false) => RunAsync(async () =>
    {
        if (!Valid(password)) return;
        if (!string.IsNullOrEmpty(otp) && (otp.Length != 6 || !otp.All(char.IsAsciiDigit)))
        {
            Message = Text.OtpLength;
            return;
        }
        if (!verifying) Pairing.Clear();
        else if (!Pairing.Visible || string.IsNullOrEmpty(otp))
        {
            Message = Text.MissingOtp;
            return;
        }
        try
        {
            if (!await login(new { server_url = ServerUrl, username = Username, password, otp_code = otp ?? "" }))
                Message = Text.Denied;
            else Pairing.Clear();
        }
        catch (ApiException error)
        {
            Message = Text.AuthenticationError(error, pairing: false);
        }
    });

    /// <summary>Получает данные привязки и отображает только известные причины отказа.</summary>
    internal Task PairAsync(string? password) => RunAsync(async () =>
    {
        if (Pairing.Visible || !Valid(password)) return;
        try
        {
            var result = await Api.PostAsync("/api/local/auth/2fa/pair",
                new { server_url = ServerUrl, username = Username, password }, Token);
            Token.ThrowIfCancellationRequested();
            Pairing.Show(result);
        }
        catch (ApiException error)
        {
            Message = Text.AuthenticationError(error, pairing: true);
        }
    });

    public override void Dispose()
    {
        Pairing.Clear();
        base.Dispose();
    }
}
