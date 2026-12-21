using System.IO;
using System.Text.Json.Serialization;

namespace FinancialAdmin;

/// <summary>Содержит курсор подписки и доступную оболочке часть снимка сеанса.</summary>
internal sealed record ApplicationState(
    [property: JsonRequired] string InstanceId,
    [property: JsonRequired] string SessionId,
    [property: JsonRequired] long Sequence,
    [property: JsonRequired] DateTimeOffset UpdatedAt,
    [property: JsonRequired] bool Authenticated,
    string? Username,
    string? Role,
    bool? MtlsVerified,
    string? Reason,
    string[]? Actions,
    ApplicationState.Job[]? Jobs)
{
    /// <summary>Сохраняет неизвестное состояние задания без подмены его успешным результатом.</summary>
    internal sealed record Job([property: JsonRequired] string JobId, [property: JsonRequired] string Status);

    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };

    /// <summary>Отклоняет повреждённый курсор и время без указания UTC.</summary>
    internal static ApplicationState Parse(JsonElement data)
    {
        var state = data.Deserialize<ApplicationState>(Options) ?? throw new JsonException();
        if (string.IsNullOrWhiteSpace(state.InstanceId) || string.IsNullOrWhiteSpace(state.SessionId)
            || state.Sequence < 0 || state.UpdatedAt.Offset != TimeSpan.Zero
            || data.GetProperty("updated_at").GetString() is not { } timestamp
            || !(timestamp.EndsWith('Z') || timestamp.EndsWith("+00:00", StringComparison.Ordinal)))
            throw new JsonException();
        return state;
    }
}

/// <summary>Обозначает несовместимые компоненты установочного комплекта.</summary>
internal sealed class IncompatibleBackendException : Exception;

/// <summary>Согласует версию и восстанавливает подписку только чтением состояния.</summary>
internal sealed partial class LocalApi
{
    private readonly CancellationTokenSource lifetime = new();

    /// <summary>Сверяет возможности и PID с проверенным владельцем TCP-соединения.</summary>
    internal async Task NegotiateAsync(Func<int> owner, CancellationToken token)
    {
        try
        {
            var result = await SendAsync(HttpMethod.Get, "/ipc/ready", null, token);
            int pid = result.GetProperty("pid").GetInt32();
            var capabilities = result.GetProperty("capabilities").EnumerateArray().Select(x => x.GetString()).ToHashSet();
            if (pid <= 0 || pid != owner() || result.GetProperty("version").GetInt32() != 1
                || !capabilities.IsSupersetOf(["snapshot", "events"]))
                throw new IncompatibleBackendException();
        }
        catch (Exception error) when (error is JsonException or InvalidOperationException or KeyNotFoundException
            or FormatException or ApiException { Status: 404 })
        {
            throw new IncompatibleBackendException();
        }
    }

    /// <summary>Читает полное состояние с курсором для следующей подписки.</summary>
    internal async Task<ApplicationState> SnapshotAsync(CancellationToken token = default)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token, lifetime.Token);
        deadline.CancelAfter(TimeSpan.FromSeconds(15));
        return ApplicationState.Parse(await SendAsync(HttpMethod.Get, "/ipc/state", null, deadline.Token));
    }

    /// <summary>Перечитывает снимок при потере связи, смене сеанса и разрыве последовательности.</summary>
    internal async Task ObserveAsync(ApplicationState current, Action<ApplicationState> apply, CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, lifetime.Token);
        bool reload = false;
        while (!stop.IsCancellationRequested)
        {
            try
            {
                if (reload)
                {
                    await Task.Delay(250, stop.Token);
                    current = await SnapshotAsync(stop.Token);
                    stop.Token.ThrowIfCancellationRequested();
                    apply(current);
                    if (stop.IsCancellationRequested) return;
                }
                var url = Endpoint($"/ipc/events?instance_id={Uri.EscapeDataString(current.InstanceId)}"
                    + $"&session_id={Uri.EscapeDataString(current.SessionId)}&after={current.Sequence}");
                await foreach (var data in ReadEventsAsync(url, stop.Token))
                {
                    stop.Token.ThrowIfCancellationRequested();
                    if (data.TryGetProperty("reset", out _)) break;
                    var next = ApplicationState.Parse(data);
                    if (next.InstanceId != current.InstanceId || next.SessionId != current.SessionId
                        || next.Sequence != current.Sequence + 1) break;
                    current = next;
                    apply(current);
                    if (stop.IsCancellationRequested) return;
                }
            }
            catch (Exception error) when (error is IOException or HttpRequestException or OperationCanceledException
                or ApiException or JsonException or InvalidOperationException or KeyNotFoundException)
            {
                if (stop.IsCancellationRequested) return;
            }
            reload = true;
        }
    }
}
