namespace FinancialAdmin.Desktop;

/// <summary>Применяет проверенный Python отчёт к карте текущего раздела.</summary>
internal sealed class NetworkMapViewModel(bool english, LocalApi api, Action<JsonElement> show)
    : PageViewModel(english, api)
{
    /// <summary>Запрашивает новый снимок по команде пользователя.</summary>
    public override Task RefreshAsync() => LoadAsync(true);

    /// <summary>Читает снимок топологии; при фоновом вызове не переводит экран в состояние Busy.</summary>
    internal Task LoadAsync(bool refresh, bool background = false) => background
        ? RunBackgroundAsync(ct => LoadCoreAsync(refresh, ct))
        : RunAsync(() => LoadCoreAsync(refresh, Token));

    /// <summary>Выполняет запрос топологии с учётом отмены устаревшего фонового вызова.</summary>
    private async Task LoadCoreAsync(bool refresh, CancellationToken cancellationToken)
    {
        var report = await Api.GetAsync("/api/local/monitoring/topology" + (refresh ? "?refresh=true" : ""), cancellationToken);
        cancellationToken.ThrowIfCancellationRequested();
        show(report);
    }
}
