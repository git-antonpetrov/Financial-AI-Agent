namespace FinancialAdmin.Desktop;

/// <summary>Применяет проверенный Python отчёт к карте текущего раздела.</summary>
internal sealed class NetworkMapViewModel(bool english, LocalApi api, Action<JsonElement> show)
    : PageViewModel(english, api)
{
    /// <summary>Запрашивает новый снимок по команде пользователя.</summary>
    public override Task RefreshAsync() => LoadAsync(true);

    /// <summary>Читает снимок по таймеру без принудительного опроса хоста.</summary>
    internal Task LoadAsync(bool refresh) => RunAsync(async () =>
    {
        var report = await Api.GetAsync("/api/local/monitoring/topology" + (refresh ? "?refresh=true" : ""));
        Token.ThrowIfCancellationRequested();
        show(report);
    });
}
