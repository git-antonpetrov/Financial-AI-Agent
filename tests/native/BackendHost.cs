using System.Net;
using System.Net.Http;
using System.Text.Json;
using FinancialAdmin;

/// <summary>Проверяет контракты запуска и восстановления на уровне транспорта WPF.</summary>
internal static partial class Program
{
    /// <summary>Запускает установленный рядом бэкенд и восстанавливает подписку с устаревшим курсором.</summary>
    private static async Task CheckBackendAsync()
    {
        using var host = new Sidecar();
        using var api = await host.ConnectAsync();
        var state = await api.SnapshotAsync();
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        ApplicationState? recovered = null;
        await api.ObserveAsync(state with { Sequence = long.MaxValue }, next =>
        {
            recovered = next;
            stop.Cancel();
        }, stop.Token);
        if (recovered?.InstanceId != state.InstanceId || recovered.Sequence < state.Sequence)
            throw new InvalidOperationException("Backend did not restore the current snapshot");
        Console.WriteLine("Managed backend, ready and snapshot recovery passed.");
    }

    /// <summary>Проверяет ошибки комплекта, Int64, UTC, необязательные поля, обрыв и смену сеанса.</summary>
    private static async Task TestSubscriptionAsync()
    {
        using var handler = new StateHandler();
        using var api = new LocalApi(54321, "isolated-test", () => true, handler);
        foreach (var invalid in new[] { "invalid", "{}", """{"version":2,"pid":1,"capabilities":["snapshot","events"]}""",
            """{"version":1,"pid":2,"capabilities":["snapshot","events"]}""", """{"version":1,"pid":1,"capabilities":[]}""" })
        {
            handler.Ready = invalid;
            try
            {
                await api.NegotiateAsync(() => 1, default);
                throw new InvalidOperationException("Accepted incompatible response");
            }
            catch (IncompatibleBackendException) { }
        }
        try
        {
            await api.GetAsync("/api/local/monitoring");
            throw new Exception("Missing structured failure");
        }
        catch (ApiException error) when (error is { Status: 503, Code: "unavailable", Retryable: true, OperationId: "demo" }
            && error.Parameters.ValueKind == JsonValueKind.Object) { }
        using var progressTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(12));
        var completed = false;
        await foreach (var frame in api.ProgressAsync("retained", progressTimeout.Token))
            completed = frame.GetProperty("status").GetString() == "done";
        if (!completed || handler.ProgressReads != 5) throw new InvalidOperationException("Lost accepted upload");
        var state = await api.SnapshotAsync();
        if (state.Sequence != long.MaxValue || state.Username != null || state.UpdatedAt.Offset != TimeSpan.Zero
            || state.Jobs?.Single().Status != "unknown_future_status") throw new InvalidOperationException("Invalid state");
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var received = new List<long>();
        await api.ObserveAsync(state, next =>
        {
            received.Add(next.Sequence);
            if (received.Count == 3) stop.Cancel();
        }, stop.Token);
        if (!received.SequenceEqual([1L, 2L, 4L]) || handler.Streams != 2 || handler.Snapshots != 3)
            throw new InvalidOperationException("Replay or recovery failed");
    }

    /// <summary>Завершает первый поток без события, во втором передаёт устаревший сеанс после верного снимка.</summary>
    private sealed class StateHandler : HttpMessageHandler
    {
        internal int Streams, Snapshots, ProgressReads;
        internal string Ready = "";

        /// <summary>Формирует снимок с необязательными полями и неизвестным статусом задания.</summary>
        private static string State(long sequence, string session = "current") => JsonSerializer.Serialize(new
        {
            instance_id = "app", session_id = session, sequence, authenticated = true,
            updated_at = "2026-12-21T11:00:00Z", jobs = new[] { new { job_id = "a", status = "unknown_future_status" } }
        });

        /// <summary>Принимает только чтение с правильным секретом и курсором.</summary>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (request.Method != HttpMethod.Get || request.Headers.GetValues("X-Local-Secret").Single() != "isolated-test")
                throw new Exception("Unexpected command");
            if (request.RequestUri!.AbsolutePath == "/api/local/monitoring")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable)
                {
                    Content = new StringContent(
                        """{"code":"unavailable","params":{},"retryable":true,"operation_id":"demo"}""")
                });
            string body = request.RequestUri.PathAndQuery switch
            {
                "/api/local/progress/retained" when ++ProgressReads <= 4 => "",
                "/api/local/progress/retained" => "data: {\"status\":\"done\"}\n\n",
                "/ipc/ready" => Ready,
                "/ipc/state" => State(++Snapshots switch { 1 => long.MaxValue, 2 => 1, _ => 4 }),
                "/ipc/events?instance_id=app&session_id=current&after=9223372036854775807" when ++Streams == 1 => "",
                "/ipc/events?instance_id=app&session_id=current&after=1" when ++Streams == 2 =>
                    $"data: {State(2)}\n\ndata: {State(3, "expired")}\n\n",
                _ => throw new Exception("Invalid cursor")
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }
}
