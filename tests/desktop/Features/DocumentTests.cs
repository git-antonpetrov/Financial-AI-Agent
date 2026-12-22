using System.Net;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет каталог, фильтры реестра, карточку редакции, заявки агентов, выравнивание счётчика, очередь и аудит.</summary>
public sealed class DocumentTests
{
    [Fact]
    /// <summary>Передаёт поисковый запрос в теле POST и применяет фильтры реестра редакций с экранированием.</summary>
    public Task CatalogSearchAndRegistryFilters() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var window = new Window { Width = 705, Height = 500, Content = new CatalogView { DataContext = catalog } };
        try
        {
            window.Show();
            catalog.Query = "a & b";
            await catalog.LoadAsync(CatalogMode.Catalog);
            Assert.Equal("/api/local/documents/search?limit=20&offset=0", handler.Path);
            Assert.Equal(catalog.Query, handler.Query);

            catalog.Request = "-1";
            await catalog.LoadAsync(CatalogMode.Registry);
            Assert.True(catalog.IsCatalog);
            Assert.Equal(catalog.Text.Invalid, catalog.Message);

            catalog.Request = "17";
            catalog.Uploader = "a&b";
            catalog.Agent = 2;
            catalog.Source = 2;
            catalog.Justified = 1;
            await catalog.LoadAsync(CatalogMode.Registry);
            Assert.True(catalog.IsRegistry);
            Assert.Contains("uploaded_by=a%26b", handler.Path);
            Assert.Contains("request_id=17", handler.Path);
            Assert.Contains("agent_name=bank", handler.Path);
            Assert.Contains("has_justification=true", handler.Path);
            Assert.Contains("source_type=agent_request", handler.Path);
            await catalog.ResetAsync();
            Assert.Equal("/api/local/documents/registry?limit=20&offset=0", handler.Path);
            Assert.Equal("a & b", catalog.Query);
            await catalog.LoadAsync(CatalogMode.Catalog);
            await catalog.ResetAsync();
            Assert.Equal("/api/local/documents?limit=20&offset=0", handler.Path);
            Assert.Empty(catalog.Query);
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Открывает частичную и полную карточку редакции, листает основания, ставит переиндексацию и сохраняет оригинал.</summary>
    public Task RevisionCardDetailsOriginsPaginationAndDownload() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var window = new Window { Width = 705, Height = 500, Content = new CatalogView { DataContext = catalog } };
        string file = Path.GetTempFileName();
        try
        {
            window.Show();
            handler.Partial = true;
            await catalog.ShowRevisionAsync(handler.Revision);
            Assert.True(catalog.ShowingDetails);
            Assert.Contains("sample.txt", catalog.Heading);
            Assert.Contains(catalog.Text.Empty, catalog.Heading);
            Assert.Equal(catalog.Text.Empty, Assert.Single(catalog.Fields).Value);

            handler.Partial = false;
            await catalog.ShowRevisionAsync(handler.Revision);
            Assert.True(catalog.ShowingDetails);
            Assert.True(catalog.Later);
            Assert.Contains(catalog.Fields, field => field.Value == "sample");

            await catalog.OriginsAsync(1);
            Assert.True(catalog.Earlier);
            Assert.False(catalog.Later);
            Assert.EndsWith("origins_offset=20", handler.Path);

            await catalog.QueueAsync(true);
            Assert.EndsWith("/reindex", handler.Path);
            Assert.Equal(catalog.Text.Queued, catalog.Message);

            await catalog.SaveAsync(file);
            Assert.Equal("original", await File.ReadAllTextAsync(file));
            window.UpdateLayout();

            handler.RefuseDownload = true;
            await File.WriteAllTextAsync(file, "preserve");
            await catalog.SaveAsync(file);
            Assert.Equal("preserve", await File.ReadAllTextAsync(file));
            Assert.NotEmpty(catalog.Message);
        }
        finally
        {
            window.Close();
            File.Delete(file);
        }
    });

    [Fact]
    /// <summary>Обрабатывает fallback перевода, метаданные решений, сохранение выбора и частичное одобрение заявок агента.</summary>
    public Task AgentRequestsTranslationPartialApprovalAndSelection() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        var sources = new Dictionary<string, UploadSource>();
        using var requests = new RequestsViewModel(true, api) { Sources = sources };
        var window = new Window { Width = 705, Height = 500, Content = new RequestsView { DataContext = requests } };
        string file = Path.GetTempFileName();
        try
        {
            window.Show();
            await requests.RefreshAsync();
            Assert.Equal(4, requests.Rows.Length);
            Assert.Contains("Документ", requests.Rows[0].Title);
            Assert.Equal(handler.Revision, Assert.Single(requests.Rows[2].Revisions).Id);
            Assert.Contains("auditor_lead", requests.Rows[3].Details);

            requests.Comment = "Согласовано комитетом";
            foreach (var row in requests.Rows)
            {
                row.Chosen = true;
                row.SetFile(file);
            }
            Assert.Equal(2, requests.Selection.Length);

            await requests.RefreshAsync();
            Assert.Equal(2, requests.Selection.Length);
            Assert.All(requests.Selection, row => Assert.Equal(file, row.FilePath));

            requests.Batch = requests.Selection;
            Assert.True(requests.CanConfirm);
            await requests.DecideAsync(true, requests.Batch);
            var upload = Assert.Single(handler.Uploads);
            Assert.Equal("12", upload["request_ids"]);
            Assert.Equal("Согласовано комитетом", upload["operator_comment"]);
            Assert.True(requests.ApprovalAccepted);
            Assert.Empty(requests.Batch);
            Assert.Empty(requests.Comment);
            Assert.Null(Assert.Single(requests.Selection).FilePath);
            Assert.False(upload.ContainsKey("reason"));
            Assert.Contains(requests.Text.AlreadyProcessed, requests.Outcome);
            Assert.Equal(15, Assert.Single(requests.Selection).Id);
            window.UpdateLayout();
        }
        finally
        {
            window.Close();
            File.Delete(file);
        }
    });

    /// <summary>Сохраняет вложение до закрытия диалога при отказе по всем заявкам.</summary>
    [Fact]
    public Task RefusedApprovalKeepsFilesUntilCancelled() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler { RefuseApproval = true };
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var requests = new RequestsViewModel(false, api);
        await requests.RefreshAsync();
        var row = requests.Rows[0];
        requests.Batch = [row];
        Assert.False(requests.CanConfirm);
        string file = Path.GetTempFileName();
        try
        {
            row.SetFile(file);
            requests.Comment = "Обоснование";
            await requests.DecideAsync(true, requests.Batch);
            Assert.False(requests.ApprovalAccepted);
            Assert.True(requests.CanConfirm);
            Assert.Equal(file, Assert.Single(requests.Batch).FilePath);
            Assert.Equal("Обоснование", requests.Comment);
            Assert.Empty(handler.Uploads);
            Assert.Contains(requests.Text.AlreadyProcessed, requests.Outcome);
            requests.ClearBatch();
            Assert.Null(row.FilePath);
            Assert.Empty(requests.Comment);
            Assert.False(requests.CanConfirm);
        }
        finally { File.Delete(file); }
    });

    [Theory]
    [InlineData(960)]
    [InlineData(700)]
    /// <summary>Проверяет видимость и вертикальное выравнивание счётчика выбранных заявок относительно кнопок панели.</summary>
    public Task RequestsCountVisibilityAndAlignment(double width) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var requests = new RequestsViewModel(false, api);
        var view = new RequestsView { DataContext = requests };
        var window = new Window { Width = width, Height = 500, Content = view };
        try
        {
            window.Show();
            await requests.RefreshAsync();
            window.UpdateLayout();

            VerifyAlignment(view, window, $"{requests.Text.Selected} · 0");

            requests.Rows[0].Chosen = true;
            window.UpdateLayout();

            VerifyAlignment(view, window, $"{requests.Text.Selected} · 1");
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Проверяет ручное основание, валидацию имён, отмену передачи, повтор и новую загрузку в очереди.</summary>
    public Task ManualUploadOriginQueueCancelAndRepeat() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        var sources = new Dictionary<string, UploadSource>();
        string existingJobId = Guid.NewGuid().ToString();
        string file = Path.GetTempFileName();
        sources[existingJobId] = new UploadSource(file, "bank", "", "", "Согласовано", 12);
        using var uploads = new UploadFormViewModel(false, api) { Sources = sources };
        var window = new Window { Width = 705, Height = 500, Content = new UploadFormView { DataContext = uploads } };
        try
        {
            window.Show();
            var state = new ApplicationState("instance", "session", 1, DateTimeOffset.UtcNow, true,
                null, null, null, null, null, [new(existingJobId, "done")]);
            Assert.True(uploads.Empty);
            uploads.UpdateState(state);
            uploads.UpdateState(state);
            Assert.False(uploads.Empty);
            Assert.Equal(12, Assert.Single(uploads.Jobs).Source?.Request);

            uploads.Reason = "обоснование";
            uploads.Select([file, "invalid\nname.txt"]);
            await uploads.SendAsync();
            Assert.Equal(uploads.Text.Invalid, uploads.Message);
            Assert.Empty(handler.Uploads);

            uploads.Select([file]);
            handler.UploadStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            handler.HoldUpload = new(TaskCreationOptions.RunContinuationsAsynchronously);
            Task cancelledTransfer = uploads.SendAsync();
            await handler.UploadStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
            uploads.Stop();
            await cancelledTransfer.WaitAsync(TimeSpan.FromSeconds(10));
            handler.UploadStarted = null;
            handler.HoldUpload = null;
            Assert.Equal(uploads.Text.TransferCancelled, uploads.Message);
            Assert.NotEqual(DesktopText.For(false).Cancelled, uploads.Message);
            Assert.NotEqual(DesktopText.For(true).Cancelled, new DocumentText(true).TransferCancelled);

            uploads.Select([file]);
            await uploads.SendAsync();
            Assert.Equal(uploads.Reason, handler.Uploads.Last()["reason"]);
            Assert.Equal("ru", handler.Uploads.Last()["reason_language"]);
            Assert.Equal(2, uploads.Jobs.Count);
            window.UpdateLayout();

            uploads.Selected = uploads.Jobs.Last();
            string previousId = uploads.Selected.Id;
            await uploads.CancelAsync();
            Assert.EndsWith("/" + previousId + "/cancel", handler.Path);

            int before = handler.Uploads.Count;
            foreach (string status in new[] { "receiving", "waiting", "processing", "server_processing", "unknown" })
            {
                uploads.Selected.Update(status);
                Assert.False(uploads.Selected.CanStartNew);
                await uploads.RepeatAsync(true, () => throw new InvalidOperationException("Unexpected picker"));
                Assert.Equal(before, handler.Uploads.Count);
            }

            uploads.Selected.Update("cancelled");
            var moved = Directory.CreateTempSubdirectory();
            try
            {
                string replacement = Path.Combine(moved.FullName, Path.GetFileName(file));
                File.Move(file, replacement);
                await uploads.RepeatAsync(false, () => Task.FromResult<string?>(null));
                Assert.Equal(before, handler.Uploads.Count);

                await uploads.RepeatAsync(false, () => Task.FromResult<string?>("invalid\nname.txt"));
                Assert.Equal(uploads.Text.Invalid, uploads.Message);
                Assert.Equal(before, handler.Uploads.Count);

                await uploads.RepeatAsync(false, () => Task.FromResult<string?>(replacement));
                Assert.Equal(before + 1, handler.Uploads.Count);
                Assert.Equal(previousId, handler.Uploads.Last()["retry_id"]);
                Assert.Equal(uploads.Reason, handler.Uploads.Last()["reason"]);
                Assert.Equal(replacement, uploads.Jobs.Last().Source?.Path);

                uploads.Selected.Update("completed");
                await uploads.RepeatAsync(true, () => Task.FromResult<string?>(replacement));
                Assert.Equal(before + 2, handler.Uploads.Count);
                Assert.Equal("true", handler.Uploads.Last()["new_upload"]);
                Assert.False(handler.Uploads.Last().ContainsKey("retry_id"));
            }
            finally
            {
                moved.Delete(recursive: true);
            }

            uploads.Dispose();
            uploads.UpdateState(state);
            Assert.True(uploads.Empty);
            Assert.True(uploads.Token.IsCancellationRequested);
        }
        finally
        {
            window.Close();
            if (File.Exists(file)) File.Delete(file);
        }
    });

    [Fact]
    /// <summary>Отображает подтверждение цепочки аудита и очищает устаревший статус при отказе проверки.</summary>
    public Task AuditVerificationAndStaleVerificationClear() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var audit = new AuditViewModel(true, api);
        var window = new Window { Width = 705, Height = 500, Content = new AuditView { DataContext = audit } };
        try
        {
            window.Show();
            await audit.RefreshAsync();
            Assert.Contains(audit.Text.Verified, audit.Verification);
            Assert.Single(audit.Entries);

            handler.RefuseVerification = true;
            await audit.RefreshAsync();
            Assert.Equal("", audit.Verification);
            Assert.Single(audit.Entries);
            Assert.NotEmpty(audit.Message);
            window.UpdateLayout();
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Сверяет видимость и вертикальный центр счётчика заявок с кнопками верхней панели.</summary>
    private static void VerifyAlignment(RequestsView view, Window window, string expectedCount)
    {
        var toolbar = view.GetVisualDescendants().OfType<WrapPanel>().First();
        var counter = toolbar.GetVisualDescendants().OfType<TextBlock>()
            .Single(label => label.IsVisible && label.Text == expectedCount);
        var buttons = toolbar.GetVisualDescendants().OfType<Button>().Where(button => button.IsVisible).ToArray();
        Assert.Equal(2, buttons.Length);

        Point counterTopLeft = counter.TranslatePoint(new Point(0, 0), window)
            ?? throw new InvalidOperationException("Counter position unavailable.");
        Point counterCenter = counter.TranslatePoint(new Point(0, counter.Bounds.Height / 2), window)
            ?? throw new InvalidOperationException("Counter center unavailable.");
        Assert.True(counter.Bounds.Width > 0 && counter.Bounds.Height > 0);
        Assert.True(counterTopLeft.X + counter.Bounds.Width <= window.Bounds.Width + 1);

        foreach (var button in buttons)
        {
            Point buttonTopLeft = button.TranslatePoint(new Point(0, 0), window)
                ?? throw new InvalidOperationException("Button position unavailable.");
            Point buttonCenter = button.TranslatePoint(new Point(0, button.Bounds.Height / 2), window)
                ?? throw new InvalidOperationException("Button center unavailable.");
            Assert.True(counterTopLeft.X >= buttonTopLeft.X + button.Bounds.Width - 1,
                "Счётчик заявок перекрывает кнопку панели.");
            Assert.True(Math.Abs(counterCenter.Y - buttonCenter.Y) <= 4.0,
                $"Счётчик заявок смещён по вертикали: counter={counterCenter.Y:F1}, button={buttonCenter.Y:F1}.");
        }
    }

    /// <summary>Имитирует локальный API каталога, заявок, загрузки и журнала аудита.</summary>
    private sealed class DocumentsHandler : HttpMessageHandler
    {
        internal string Path = "", Query = "";
        internal bool Partial { get; set; }
        internal readonly Guid Revision = Guid.Parse("12345678-1234-1234-1234-123456789abc");
        internal readonly List<Dictionary<string, string>> Uploads = [];
        internal bool RefuseVerification;
        internal bool RefuseApproval;
        internal bool RefuseDownload;
        internal TaskCompletionSource? UploadStarted;
        internal TaskCompletionSource? HoldUpload;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Path = request.RequestUri!.PathAndQuery;
            string route = request.RequestUri.AbsolutePath;
            if (route.EndsWith("/search"))
                Query = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token)).GetProperty("q").GetString()!;
            if (route.EndsWith("/process"))
            {
                if (HoldUpload != null)
                {
                    UploadStarted?.TrySetResult();
                    await HoldUpload.Task.WaitAsync(token);
                }
                var data = new Dictionary<string, string>();
                foreach (var part in (MultipartFormDataContent)request.Content!)
                    if (part is StringContent) data.Add(part.Headers.ContentDisposition!.Name!.Trim('"'), await part.ReadAsStringAsync(token));
                Uploads.Add(data);
            }
            if (route.EndsWith("/original") && RefuseDownload) return new(HttpStatusCode.Forbidden);
            if (route.EndsWith("/verify") && RefuseVerification) return new(HttpStatusCode.Forbidden);
            string body = route switch
            {
                "/api/local/agent-requests" => """
                    [{"id":15,"status":"pending","agent_name":"bank","document_name_ru":"Документ"},
                     {"id":12,"status":"pending","agent_name":"bank"},{"id":3,"status":"approved",
                      "linked_revisions":[{"document_id":"doc-1","revision_id":"12345678-1234-1234-1234-123456789abc","origin_id":"orig-1","uploaded_at":"2026-12-12T10:05:00Z"}]},
                     {"id":13,"agent_name":"invest","status":"rejected","rejected_by":"auditor_lead","rejected_at":"2026-12-12T10:30:00Z"}]
                    """,
                "/api/local/agent-requests/approve" when RefuseApproval => """
                    {"status":"error","results":[{"request_id":15,"status":"rejected","error":"already_processed"}]}
                    """,
                "/api/local/agent-requests/approve" => """
                    {"status":"partial","results":[{"request_id":12,"status":"approved","changed":true,"version":2,"error":null},{"request_id":15,"status":"rejected","changed":false,"version":2,"error":"already_processed"}]}
                    """,
                "/api/local/process" => JsonSerializer.Serialize(new { job_id = Guid.NewGuid() }),
                "/api/local/audit/verify" => """{"verified":true,"total_events":1}""",
                "/api/local/audit/logs" => """{"items":[{"actor":"admin","status":"SUCCESS","action":"test"}]}""",
                _ when route.StartsWith("/api/local/progress/") => "data: {\"status\":\"done\"}\n\n",
                _ when route.EndsWith("/original") => "original",
                _ when route.EndsWith("/reindex") => """{"status":"queued"}""",
                _ when Partial && route.EndsWith(Revision.ToString()) => JsonSerializer.Serialize(new
                {
                    revision_id = Revision,
                    filename = "sample.txt",
                    origins = Array.Empty<object>(),
                    origins_total = 0
                }),
                _ when route.EndsWith(Revision.ToString()) => JsonSerializer.Serialize(new
                {
                    revision_id = Revision,
                    filename = "test",
                    stage = "done",
                    publication = "published",
                    legal_status = "active",
                    origins_total = 21,
                    text = "sample"
                }),
                _ => """{"total":0,"items":[]}"""
            };
            return new(HttpStatusCode.OK) { Content = new StringContent(body) };
        }
    }
}
