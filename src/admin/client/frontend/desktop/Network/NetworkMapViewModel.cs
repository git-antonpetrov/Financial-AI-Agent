namespace FinancialAdmin.Desktop;

/// <summary>Применяет проверенный Python отчёт к карте текущего раздела.</summary>
internal sealed class NetworkMapViewModel(bool english, LocalApi api, Action<JsonElement> show)
    : PageViewModel(english, api)
{
    public override Task RefreshAsync() => RunAsync(async () =>
    {
        var report = await Api.GetAsync("/api/local/monitoring/topology?refresh=true");
        Token.ThrowIfCancellationRequested();
        show(report);
    });
}
