using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет локальный HTTP-транспорт LocalApi против настоящего loopback-сервера.</summary>
public sealed class TransportTests
{
    /// <summary>Подбирает свободный локальный TCP-порт на интерфейсе 127.0.0.1.</summary>
    private static ushort AllocateLoopbackPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return (ushort)((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>Запускает одноразовый HttpListener на 127.0.0.1 со случайным портом и обработчиком запросов.</summary>
    private static async Task RunLoopbackServerAsync(
        Func<HttpListenerContext, Task> handle,
        Func<ushort, Task> test)
    {
        ushort port = AllocateLoopbackPort();
        using var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        using var stop = new CancellationTokenSource();
        var serverTask = Task.Run(async () =>
        {
            while (!stop.IsCancellationRequested)
            {
                HttpListenerContext context;
                try
                {
                    context = await listener.GetContextAsync().WaitAsync(stop.Token);
                }
                catch (OperationCanceledException) { break; }
                catch (HttpListenerException) { break; }
                catch (ObjectDisposedException) { break; }

                try
                {
                    await handle(context);
                }
                finally
                {
                    try { context.Response.Close(); }
                    catch (ObjectDisposedException) { }
                    catch (HttpListenerException) { }
                }
            }
        });

        try
        {
            await test(port);
        }
        finally
        {
            stop.Cancel();
            listener.Stop();
            await serverTask;
        }
    }

    /// <summary>Записывает текстовое тело ответа с указанным кодом состояния.</summary>
    private static async Task WriteTextAsync(HttpListenerResponse response, int statusCode, string body, string contentType = "application/json")
    {
        response.StatusCode = statusCode;
        response.ContentType = contentType;
        byte[] bytes = Encoding.UTF8.GetBytes(body);
        response.ContentLength64 = bytes.Length;
        await response.OutputStream.WriteAsync(bytes);
    }

    [Theory]
    [InlineData("https://example.invalid/api/local/auth/status")]
    [InlineData("/api/local/../other")]
    [InlineData("/other/route")]
    /// <summary>Отклоняет внешние адреса, выход за префикс пути и неразрешённые маршруты.</summary>
    public async Task RejectsNonLocalAndTraversalPaths(string invalidPath)
    {
        using var api = new LocalApi(AllocateLoopbackPort(), "local-secret-fixture", () => true);
        await Assert.ThrowsAsync<ArgumentException>(() => api.GetAsync(invalidPath));
    }

    [Fact]
    /// <summary>Передаёт заголовок X-Local-Secret на loopback-сервер и разбирает JSON-ответ.</summary>
    public async Task SendsLocalSecretHeaderToLoopbackServer()
    {
        const string expectedSecret = "loopback-secret-fixture";
        string? observedSecret = null;
        string? observedPath = null;

        await RunLoopbackServerAsync(
            async context =>
            {
                observedSecret = context.Request.Headers["X-Local-Secret"];
                observedPath = context.Request.Url?.AbsolutePath;
                await WriteTextAsync(context.Response, 200, """{"status":"ok","value":42}""");
            },
            async port =>
            {
                using var api = new LocalApi(port, expectedSecret, () => true);
                JsonElement response = await api.GetAsync("/ipc/ready");
                Assert.Equal("ok", response.GetProperty("status").GetString());
                Assert.Equal(42, response.GetProperty("value").GetInt32());
                Assert.True(api.Reachable);
            });

        Assert.Equal(expectedSecret, observedSecret);
        Assert.Equal("/ipc/ready", observedPath);
    }

    [Theory]
    [InlineData(401)]
    [InlineData(403)]
    /// <summary>Возвращает ApiException при отказе сервера по неверному X-Local-Secret.</summary>
    public async Task RejectsWrongSecretWith401And403(int statusCode)
    {
        const string serverSecret = "expected-server-secret";

        await RunLoopbackServerAsync(
            async context =>
            {
                string? header = context.Request.Headers["X-Local-Secret"];
                if (header != serverSecret)
                {
                    await WriteTextAsync(context.Response, statusCode, """{"code":"invalid_secret","detail":"denied"}""");
                    return;
                }
                await WriteTextAsync(context.Response, 200, """{"status":"ok"}""");
            },
            async port =>
            {
                using var api = new LocalApi(port, "wrong-client-secret", () => true);
                ApiException error = await Assert.ThrowsAsync<ApiException>(() => api.GetAsync("/ipc/ready"));
                Assert.Equal(statusCode, error.Status);
                Assert.Equal("invalid_secret", error.Code);
            });
    }

    [Fact]
    /// <summary>Запрещает автоматический редирект 302 и не отправляет X-Local-Secret на целевой адрес.</summary>
    public async Task DisablesAutoRedirectAndDoesNotLeakSecret()
    {
        int targetHits = 0;
        string? leakedSecret = null;

        await RunLoopbackServerAsync(
            async targetContext =>
            {
                Interlocked.Increment(ref targetHits);
                leakedSecret = targetContext.Request.Headers["X-Local-Secret"];
                await WriteTextAsync(targetContext.Response, 200, """{"leaked":true}""");
            },
            async targetPort =>
            {
                await RunLoopbackServerAsync(
                    async primaryContext =>
                    {
                        primaryContext.Response.StatusCode = 302;
                        primaryContext.Response.Headers["Location"] = $"http://127.0.0.1:{targetPort}/api/local/leak";
                        await WriteTextAsync(primaryContext.Response, 302, """{"detail":"redirect"}""");
                    },
                    async primaryPort =>
                    {
                        using var api = new LocalApi(primaryPort, "do-not-leak-secret", () => true);
                        ApiException error = await Assert.ThrowsAsync<ApiException>(() => api.GetAsync("/api/local/auth/mtls/status"));
                        Assert.Equal(302, error.Status);
                    });
            });

        Assert.Equal(0, targetHits);
        Assert.Null(leakedSecret);
    }

    [Fact]
    /// <summary>Фиксирует ошибку соединения и потерю доступности при закрытом порте или остановленном sidecar.</summary>
    public async Task ReportsFailureAndUnreachableWhenPortClosedOrSidecarStopped()
    {
        ushort closedPort = AllocateLoopbackPort();
        var notifications = new List<bool>();
        using (var api = new LocalApi(closedPort, "closed-port-secret", () => true))
        {
            api.ReachabilityChanged += value => notifications.Add(value);
            await Assert.ThrowsAsync<HttpRequestException>(() => api.GetAsync(LocalApi.HealthRoute));
            Assert.False(api.Reachable);
            Assert.Equal([false], notifications);
        }

        bool sidecarRunning = false;
        using (var stoppedApi = new LocalApi(closedPort, "stopped-secret", () => sidecarRunning))
        {
            await Assert.ThrowsAsync<HttpRequestException>(() => stoppedApi.GetAsync(LocalApi.HealthRoute));
            Assert.False(stoppedApi.Reachable);
        }
    }

    [Fact]
    /// <summary>Передаёт multipart-загрузку файла и структурированные поля на loopback-сервер.</summary>
    public async Task StreamsMultipartUploadToLoopbackServer()
    {
        const string secret = "upload-secret-fixture";
        string? observedSecret = null;
        string? observedContentType = null;
        string observedBody = "";
        Guid expectedJobId = Guid.NewGuid();
        string tempFile = Path.GetTempFileName();
        await File.WriteAllTextAsync(tempFile, "Тестовое содержимое документа");

        try
        {
            await RunLoopbackServerAsync(
                async context =>
                {
                    observedSecret = context.Request.Headers["X-Local-Secret"];
                    observedContentType = context.Request.ContentType;
                    using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
                    observedBody = await reader.ReadToEndAsync();
                    await WriteTextAsync(context.Response, 200, JsonSerializer.Serialize(new { job_id = expectedJobId }));
                },
                async port =>
                {
                    using var api = new LocalApi(port, secret, () => true);
                    var source = new UploadSource(tempFile, "bank", "Обновление тарифа", "ru", "Проверено");
                    string jobId = await source.SubmitAsync(api, CancellationToken.None);
                    Assert.Equal(expectedJobId.ToString(), jobId);
                });
        }
        finally
        {
            File.Delete(tempFile);
        }

        Assert.Equal(secret, observedSecret);
        Assert.NotNull(observedContentType);
        Assert.StartsWith("multipart/form-data", observedContentType, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("Тестовое содержимое документа", observedBody);
        Assert.Contains("name=agent_name", observedBody.Replace("\"", ""));
        Assert.Contains("bank", observedBody);
        Assert.Contains("name=source_type", observedBody.Replace("\"", ""));
        Assert.Contains("manual", observedBody);
        Assert.Contains("Обновление тарифа", observedBody);
        Assert.Contains("Проверено", observedBody);
    }

    [Fact]
    /// <summary>Отправляет ручной файл без agent_name, сохраняя source_type=manual.</summary>
    public async Task UploadsManualFileWithoutAgentName()
    {
        const string secret = "upload-manual-secret";
        var expectedJobId = Guid.NewGuid();
        string? observedBody = null;
        string tempFile = Path.Combine(Path.GetTempPath(), $"financial-admin-manual-{Guid.NewGuid():N}.txt");
        await File.WriteAllTextAsync(tempFile, "Ручная загрузка", Encoding.UTF8);

        try
        {
            await RunLoopbackServerAsync(
                async context =>
                {
                    using var reader = new StreamReader(context.Request.InputStream, Encoding.UTF8);
                    observedBody = await reader.ReadToEndAsync();
                    await WriteTextAsync(context.Response, 200, JsonSerializer.Serialize(new { job_id = expectedJobId }));
                },
                async port =>
                {
                    using var api = new LocalApi(port, secret, () => true);
                    var source = new UploadSource(tempFile, null, "Регламент", "ru", "");
                    string jobId = await source.SubmitAsync(api, CancellationToken.None);
                    Assert.Equal(expectedJobId.ToString(), jobId);
                });
        }
        finally
        {
            File.Delete(tempFile);
        }

        Assert.NotNull(observedBody);
        Assert.DoesNotContain("name=agent_name", observedBody.Replace("\"", ""));
        Assert.Contains("name=source_type", observedBody.Replace("\"", ""));
        Assert.Contains("manual", observedBody);
        Assert.Contains("Регламент", observedBody);
    }

    [Fact]
    /// <summary>Читает поток SSE, автоматически переподключается после обрыва и завершается на конечном статусе.</summary>
    public async Task ReadsSseProgressStreamAndReconnectsAfterDrop()
    {
        const string secret = "sse-secret-fixture";
        int connections = 0;

        await RunLoopbackServerAsync(
            async context =>
            {
                Assert.Equal(secret, context.Request.Headers["X-Local-Secret"]);
                Assert.Equal("/api/local/progress/demo-job", context.Request.Url?.AbsolutePath);
                int attempt = Interlocked.Increment(ref connections);
                context.Response.StatusCode = 200;
                context.Response.ContentType = "text/event-stream";
                string payload = attempt == 1
                    ? "data: {\"status\":\"processing\"}\n\n"
                    : "data: {\"status\":\"completed\"}\n\n";
                byte[] bytes = Encoding.UTF8.GetBytes(payload);
                await context.Response.OutputStream.WriteAsync(bytes);
                await context.Response.OutputStream.FlushAsync();
            },
            async port =>
            {
                using var api = new LocalApi(port, secret, () => true);
                using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
                var statuses = new List<string?>();
                await foreach (JsonElement item in api.ProgressAsync("demo-job", timeout.Token))
                    statuses.Add(item.GetProperty("status").GetString());
                Assert.Equal(["processing", "completed"], statuses);
            });

        Assert.Equal(2, connections);
    }

    [Fact]
    /// <summary>Скачивает поток оригинала документа с заголовком X-Local-Secret и передаёт отказ 403.</summary>
    public async Task DownloadsOriginalFileStreamAndPropagatesErrors()
    {
        const string secret = "download-secret-fixture";
        byte[] expectedBytes = Encoding.UTF8.GetBytes("Оригинал документа для проверки потока");
        bool refuse = false;

        await RunLoopbackServerAsync(
            async context =>
            {
                Assert.Equal(secret, context.Request.Headers["X-Local-Secret"]);
                if (refuse)
                {
                    await WriteTextAsync(context.Response, 403, """{"detail":"forbidden"}""");
                    return;
                }
                context.Response.StatusCode = 200;
                context.Response.ContentType = "application/octet-stream";
                context.Response.ContentLength64 = expectedBytes.Length;
                await context.Response.OutputStream.WriteAsync(expectedBytes);
            },
            async port =>
            {
                using var api = new LocalApi(port, secret, () => true);
                using var buffer = new MemoryStream();
                await api.DownloadAsync("/api/local/documents/registry/rev-1/original", buffer, CancellationToken.None);
                Assert.Equal(expectedBytes, buffer.ToArray());

                refuse = true;
                using var deniedBuffer = new MemoryStream();
                ApiException error = await Assert.ThrowsAsync<ApiException>(() =>
                    api.DownloadAsync("/api/local/documents/registry/rev-1/original", deniedBuffer, CancellationToken.None));
                Assert.Equal(403, error.Status);
                Assert.Empty(deniedBuffer.ToArray());
            });
    }

    private sealed class HangingHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    [Fact]
    /// <summary>Таймаут локального запроса не переводит LocalApi в недоступное состояние.</summary>
    public async Task LocalTimeoutDoesNotMarkClientUnreachable()
    {
        var notifications = new List<bool>();
        using var api = new LocalApi(12456, "timeout-secret-fixture", () => true, new HangingHandler());
        api.ReachabilityChanged += value => notifications.Add(value);

        await Assert.ThrowsAsync<TaskCanceledException>(() => api.TransferAsync("qwen3-vl-4b"));
        Assert.True(api.Reachable);
        Assert.Empty(notifications);
    }
}
