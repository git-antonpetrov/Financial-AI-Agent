using System.IO;
using System.Net.Http.Json;
using System.Runtime.CompilerServices;

namespace FinancialAdmin;

/// <summary>Сохраняет код отказа и структурированный ответ для экранов с разными сценариями восстановления.</summary>
internal sealed class ApiException(int status, JsonElement data) : Exception(
    data.ValueKind == JsonValueKind.Object && data.TryGetProperty("detail", out var detail)
    && detail.ValueKind == JsonValueKind.String ? detail.GetString() : $"HTTP {status}")
{
    public int Status { get; } = status;
    public new JsonElement Data { get; } = data;
    internal string? Code => Field("code") is { ValueKind: JsonValueKind.String } code ? code.GetString() : null;
    internal bool Retryable => Field("retryable").ValueKind == JsonValueKind.True;
    internal string? OperationId => Field("operation_id") is { ValueKind: JsonValueKind.String } id ? id.GetString() : null;
    internal JsonElement Parameters => Field("params");

    /// <summary>Допускает отказ без структурированных полей.</summary>
    private JsonElement Field(string key) =>
        Data.ValueKind == JsonValueKind.Object && Data.TryGetProperty(key, out var field) ? field : default;
}

/// <summary>Ограничивает все запросы защищённым локальным API, включая поток событий.</summary>
internal sealed partial class LocalApi : IDisposable
{
    /// <summary>Определяет завершение передачи и автоматического наблюдения за серверной обработкой.</summary>
    internal static bool IsUploadTerminal(string? value) =>
        value is "done" or "completed" or "cancelled" or "error" or "skipped" or "unknown" or "needs_review";

    private readonly HttpClient client;
    private readonly Func<bool> running;
    private int pending;
    internal bool Busy => pending > 0;
    internal bool Reachable { get; private set; } = true;
    internal event Action<bool>? ReachabilityChanged;
    internal const string HealthRoute = "/api/local/auth/mtls/status";
    internal const string ProbeRoute = "/api/local/auth/mtls/probe";

    /// <summary>Фиксирует доступность локального сервиса и оповещает подписчиков при изменении.</summary>
    private void SetReachable(bool value)
    {
        if (Reachable == value) return;
        Reachable = value;
        ReachabilityChanged?.Invoke(value);
    }

    /// <summary>Создаёт клиент без внешних прокси, перенаправлений и хранения cookie.</summary>
    internal LocalApi(ushort port, string secret, Func<bool> running, HttpMessageHandler? handler = null,
        ILoopbackOwner? owner = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(secret);
        this.running = running;
        client = new HttpClient(handler ?? new SocketsHttpHandler
        {
            ConnectCallback = owner is null ? null : owner.ConnectAsync,
            AllowAutoRedirect = false,
            UseProxy = false,
            UseCookies = false
        })
        {
            BaseAddress = new Uri($"http://127.0.0.1:{port}/"),
            Timeout = Timeout.InfiniteTimeSpan
        };
        client.DefaultRequestHeaders.Add("X-Local-Secret", secret);
    }

    /// <summary>Проверяет путь после нормализации URI и доступность процесса перед каждой отправкой.</summary>
    private Uri Endpoint(string path)
    {
        if (!running()) throw new HttpRequestException();
        var uri = new Uri(client.BaseAddress!, path);
        if (!client.BaseAddress!.IsBaseOf(uri) ||
            (!uri.AbsolutePath.StartsWith("/api/local/", StringComparison.Ordinal)
             && uri.AbsolutePath is not ("/ipc/ready" or "/ipc/state" or "/ipc/events")))
            throw new ArgumentException(nameof(path));
        return uri;
    }

    /// <summary>Ограничивает время чтения диагностических маршрутов и локального статуса mTLS.</summary>
    internal async Task<JsonElement> GetAsync(string path, CancellationToken token = default)
    {
        bool monitoring = path.StartsWith("/api/local/monitoring", StringComparison.Ordinal);
        if (!monitoring && path is not (HealthRoute or "/api/local/agent-requests" or "/api/local/audit/logs?limit=5"))
            return await SendAsync(HttpMethod.Get, path, null, token);
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(path == HealthRoute ? 10 : 25));
        return await SendAsync(HttpMethod.Get, path, null, deadline.Token);
    }

    /// <summary>Передаёт JSON или multipart без ручного формирования границ частей.</summary>
    internal Task<JsonElement> PostAsync(string path, object? body = null, CancellationToken token = default)
        => SendAsync(HttpMethod.Post, path, body, token);

    /// <summary>Различает ошибку HTTP и некорректные данные успешного ответа.</summary>
    private async Task<JsonElement> SendAsync(HttpMethod method, string path, object? body, CancellationToken token,
        bool download = false)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(download || method == HttpMethod.Post && path is "/api/local/workstation" or "/api/local/process"
            ? TimeSpan.FromHours(2)
            : path == ProbeRoute ? TimeSpan.FromSeconds(15) : TimeSpan.FromMinutes(3));
        bool probe = path is HealthRoute or ProbeRoute;
        if (!probe) pending++;
        try
        {
            using var request = new HttpRequestMessage(method, Endpoint(path))
            {
                Content = body switch
                {
                    null => null,
                    HttpContent content => content,
                    _ => JsonContent.Create(body)
                }
            };
            using var response = await client.SendAsync(request, deadline.Token);
            SetReachable(true);
            return await ParseResponseAsync(response, deadline.Token);
        }
        catch (HttpRequestException)
        {
            if (!token.IsCancellationRequested) SetReachable(false);
            throw;
        }
        catch (TaskCanceledException)
        {
            if (!token.IsCancellationRequested && !deadline.IsCancellationRequested) SetReachable(false);
            throw;
        }
        finally { if (!probe) pending--; }
    }

    /// <summary>Время чтения сети ограничивает загрузчик sidecar. Скорость связи не ограничивает всю установку.</summary>
    internal Task<JsonElement> InstallAsync(object settings) =>
        SendAsync(HttpMethod.Post, "/api/local/workstation", settings, default, download: true);

    /// <summary>Запрашивает прогресс одной модели с отдельным сроком ожидания ответа.</summary>
    internal async Task<JsonElement> TransferAsync(string model)
    {
        using var deadline = new CancellationTokenSource(TimeSpan.FromSeconds(3));
        return await SendAsync(HttpMethod.Get, "/api/local/workstation/progress?model=" + Uri.EscapeDataString(model),
            null, deadline.Token);
    }

    /// <summary>Разбирает полезную нагрузку и сообщения об ошибках локального сервиса.</summary>
    private static async Task<JsonElement> ParseResponseAsync(HttpResponseMessage response, CancellationToken token)
    {
        var bytes = await response.Content.ReadAsByteArrayAsync(token);
        JsonElement data = default;
        try
        {
            if (bytes.Length != 0) data = JsonSerializer.Deserialize<JsonElement>(bytes);
        }
        catch (JsonException) when (!response.IsSuccessStatusCode)
        {
            // Отказ защиты IPC может приходить без JSON.
        }
        if (!response.IsSuccessStatusCode) throw new ApiException((int)response.StatusCode, data);
        return data;
    }

    /// <summary>Читает по одному событию прогресса, оставляя секрет только в заголовке запроса.</summary>
    internal async IAsyncEnumerable<JsonElement> ProgressAsync(string jobId, [EnumeratorCancellation] CancellationToken token)
    {
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(token, lifetime.Token);
        token = stop.Token;
        var delay = 250;
        while (true)
        {
            token.ThrowIfCancellationRequested();
            var url = Endpoint($"/api/local/progress/{Uri.EscapeDataString(jobId)}");
            await using var stream = ReadEventsAsync(url, token).GetAsyncEnumerator();
            while (true)
            {
                try
                {
                    if (!await stream.MoveNextAsync()) throw new EndOfStreamException();
                }
                catch (Exception error) when (!token.IsCancellationRequested && running()
                    && error is IOException or HttpRequestException or OperationCanceledException
                        or ApiException { Retryable: true })
                {
                    await Task.Delay(delay, token);
                    delay = Math.Min(delay * 2, 4000);
                    break;
                }
                yield return stream.Current;
                if (LocalApi.IsUploadTerminal(stream.Current.GetProperty("status").GetString()))
                    yield break;
            }
        }
    }

    /// <summary>Ограничивает ожидание заголовков и следующей строки, сохраняя долгую подписку при наличии пульса.</summary>
    private async IAsyncEnumerable<JsonElement> ReadEventsAsync(Uri url, [EnumeratorCancellation] CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(45));
        using var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        SetReachable(true);
        if (!response.IsSuccessStatusCode) await ParseResponseAsync(response, deadline.Token);
        using var reader = new StreamReader(await response.Content.ReadAsStreamAsync(token));
        while (await reader.ReadLineAsync(deadline.Token) is { } line)
        {
            deadline.CancelAfter(TimeSpan.FromSeconds(45));
            if (line.StartsWith("data:", StringComparison.Ordinal))
                yield return JsonSerializer.Deserialize<JsonElement>(line.AsSpan(5));
        }
    }

    /// <summary>Прерывает запросы при завершении работы.</summary>
    public void Dispose()
    {
        lifetime.Cancel();
        client.Dispose();
    }

    /// <summary>Передаёт оригинал через защищённый IPC без буферизации в памяти.</summary>
    internal async Task DownloadAsync(string path, Stream destination, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromMinutes(15));
        using var response = await client.GetAsync(Endpoint(path), HttpCompletionOption.ResponseHeadersRead, deadline.Token);
        if (!response.IsSuccessStatusCode) await ParseResponseAsync(response, deadline.Token);
        await response.Content.CopyToAsync(destination, deadline.Token);
    }
}
