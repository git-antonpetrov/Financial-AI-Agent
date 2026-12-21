namespace FinancialAdmin.Desktop;

/// <summary>Подтверждает вход по снимку сеанса, не сохраняя пароль и код.</summary>
internal sealed class SignInViewModel(bool english, LocalApi api, Func<object, Task<bool>> login)
    : PageViewModel(english, api)
{
    public DesktopText Text => DesktopText.For(English);
    public PairingViewModel Pairing { get; } = new(english);

    private const string ServerUrl = "https://admin.finance-ai.site";
    private const string Username = "admin";

    private bool Valid(string? password)
    {
        if (!string.IsNullOrWhiteSpace(password)) return true;
        Message = Text.Invalid;
        return false;
    }

    internal Task LoginAsync(string? password, string? otp) => RunAsync(async () =>
    {
        if (!Valid(password)) return;
        if (!string.IsNullOrEmpty(otp) && (otp.Length != 6 || !otp.All(char.IsAsciiDigit)))
        {
            Message = Text.Invalid;
            return;
        }
        Pairing.Clear();
        try
        {
            if (!await login(new { server_url = ServerUrl, username = Username, password, otp_code = otp ?? "" }))
                Message = Text.Denied;
        }
        catch (ApiException error)
        {
            Message = (error.Code ?? error.Message) switch
            {
                "errorEmptyOtp" or "2FA code required" => Text.MissingOtp,
                "errorBadOtp" or "Invalid 2FA TOTP code" => Text.WrongOtp,
                "errorOtpReused" => Text.ReusedOtp,
                _ => Text.Denied
            };
        }
    });

    internal Task PairAsync(string? password) => RunAsync(async () =>
    {
        if (Pairing.Visible || !Valid(password)) return;
        var result = await Api.PostAsync("/api/local/auth/2fa/pair",
            new { server_url = ServerUrl, username = Username, password }, Token);
        Token.ThrowIfCancellationRequested();
        Pairing.Show(result);
    });

    public override void Dispose()
    {
        Pairing.Clear();
        base.Dispose();
    }
}
