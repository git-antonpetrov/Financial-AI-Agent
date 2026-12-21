using System.Net;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Threading;

namespace FinancialAdmin.Desktop;

/// <summary>Прогоняет команды экранов через локальный HTTP-транспорт с обезличенными ответами.</summary>
internal static class DocumentChecks
{
    private static void Check(bool condition, string error)
    {
        if (!condition) throw new InvalidOperationException(error);
    }

    internal static void Run()
    {
        using var stop = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var task = CheckAsync();
        if (!task.IsCompleted)
        {
            _ = task.ContinueWith(_ => stop.Cancel(), TaskScheduler.Default);
            Dispatcher.UIThread.MainLoop(stop.Token);
        }
        if (!task.IsCompleted) throw new TimeoutException();
        task.GetAwaiter().GetResult();
    }

    private static async Task CheckAsync()
    {
        var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var sources = new Dictionary<string, UploadSource>();
        using var requests = new RequestsViewModel(true, api) { Sources = sources };
        using var uploads = new UploadFormViewModel(false, api) { Sources = sources };
        using var audit = new AuditViewModel(true, api);
        var window = new Window { Width = 705, Height = 500 };
        string file = Path.GetTempFileName();
        try
        {
            window.Show();
            window.Content = new CatalogView { DataContext = catalog };
            catalog.Query = "a & b";
            await catalog.LoadAsync(CatalogMode.Catalog);
            Check(handler.Path == "/api/local/documents/search?limit=20&offset=0" && handler.Query == catalog.Query,
                "Search text must be in the POST body.");
            catalog.Request = "-1";
            await catalog.LoadAsync(CatalogMode.Registry);
            Check(catalog.IsCatalog && catalog.Message == catalog.Text.Invalid, "Invalid request filter accepted.");
            catalog.Request = "17";
            catalog.Uploader = "a&b";
            catalog.Agent = 2;
            catalog.Source = 2;
            catalog.Justified = 1;
            await catalog.LoadAsync(CatalogMode.Registry);
            Check(catalog.IsRegistry && handler.Path.Contains("uploaded_by=a%26b") && handler.Path.Contains("request_id=17")
                && handler.Path.Contains("agent_name=bank") && handler.Path.Contains("has_justification=true")
                && handler.Path.Contains("source_type=agent_request"), "Registry filters lost.");
            handler.Partial = true;
            await catalog.ShowRevisionAsync(handler.Revision);
            Check(catalog.ShowingDetails && catalog.Heading.Contains("sample.txt") && catalog.Heading.Contains(catalog.Text.Empty)
                && catalog.Fields.Single().Value == catalog.Text.Empty, "Partial revision must remain accessible");
            handler.Partial = false;
            await catalog.ShowRevisionAsync(handler.Revision);
            Check(catalog.ShowingDetails && catalog.Later && catalog.Fields.Any(field => field.Value == "sample"), "Revision");
            await catalog.OriginsAsync(1);
            Check(catalog.Earlier && !catalog.Later && handler.Path.EndsWith("origins_offset=20"), "Origin pagination");
            await catalog.QueueAsync(true);
            Check(handler.Path.EndsWith("/reindex") && catalog.Message == catalog.Text.Queued, "Reindex");
            await catalog.SaveAsync(file);
            Check(await File.ReadAllTextAsync(file) == "original", "Download");
            window.UpdateLayout();

            handler.RefuseDownload = true;
            await File.WriteAllTextAsync(file, "preserve");
            await catalog.SaveAsync(file);
            Check(await File.ReadAllTextAsync(file) == "preserve" && catalog.Message.Length > 0, "Failed download replaced original");

            window.Content = new RequestsView { DataContext = requests };
            await requests.RefreshAsync();
            Check(requests.Rows.Length == 4 && requests.Rows[0].Title.Contains("Документ"), "Translation fallback");
            Check(requests.Rows[2].Revisions.Single().Id == handler.Revision && requests.Rows[3].Details.Contains("auditor_lead"), "Decision metadata");
            requests.Comment = "Согласовано комитетом";
            foreach (var row in requests.Rows)
            {
                row.Chosen = true;
                row.SetFile(file);
            }
            Check(requests.Selection.Length == 2, "Processed row selected");
            await requests.RefreshAsync();
            Check(requests.Selection.Length == 2 && requests.Selection.All(row => row.FilePath == file),
                "Refresh lost the selected request files");
            await requests.DecideAsync(true);
            Check(handler.Uploads.Count == 1 && handler.Uploads.Single()["request_ids"] == "12"
                && handler.Uploads.Single()["operator_comment"] == requests.Comment && !handler.Uploads.Single().ContainsKey("reason")
                && requests.Outcome.Contains(requests.Text.AlreadyProcessed)
                && requests.Selection.Single().Id == 15, "Partial approval must upload only successful rows.");
            window.UpdateLayout();

            window.Content = new UploadFormView { DataContext = uploads };
            var state = new ApplicationState("instance", "session", 1, DateTimeOffset.UtcNow, true,
                null, null, null, null, null, [new(sources.Keys.Single(), "done")]);
            Check(uploads.Empty, "Queue should start empty");
            uploads.UpdateState(state);
            uploads.UpdateState(state);
            Check(!uploads.Empty, "Job missing from queue");
            Check(uploads.Jobs.Single().Source?.Request == 12, "Lost source or duplicate job during refresh");
            uploads.Reason = "обоснование";
            uploads.Select([file, "invalid\nname.txt"]);
            await uploads.SendAsync();
            Check(uploads.Message == uploads.Text.Invalid && handler.Uploads.Count == 1,
                "Invalid multipart name must fail before sending a batch");
            uploads.Select([file]);
            handler.UploadStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
            handler.HoldUpload = new(TaskCreationOptions.RunContinuationsAsynchronously);
            var cancelledTransfer = uploads.SendAsync();
            await handler.UploadStarted.Task;
            uploads.Stop();
            await cancelledTransfer;
            handler.UploadStarted = null;
            handler.HoldUpload = null;
            Check(uploads.Message == uploads.Text.TransferCancelled
                && uploads.Message != DesktopText.For(false).Cancelled
                && new DocumentText(true).TransferCancelled != DesktopText.For(true).Cancelled,
                "Transfer cancellation must use the file transfer message");

            uploads.Select([file]);
            await uploads.SendAsync();
            Check(handler.Uploads.Last()["reason"] == uploads.Reason && handler.Uploads.Last()["reason_language"] == "ru"
                && uploads.Jobs.Count == 2, "Manual upload");
            window.UpdateLayout();

            uploads.Selected = uploads.Jobs.Last();
            string previousId = uploads.Selected.Id;
            await uploads.CancelAsync();
            Check(handler.Path.EndsWith("/" + previousId + "/cancel"), "Cancel route");
            int before = handler.Uploads.Count;
            foreach (string status in new[] { "receiving", "waiting", "processing", "server_processing", "unknown" })
            {
                uploads.Selected.Update(status);
                Check(!uploads.Selected.CanStartNew, "New upload enabled for " + status);
                await uploads.RepeatAsync(true, () => throw new Exception("Unexpected picker"));
                Check(handler.Uploads.Count == before, "Duplicate upload for " + status);
            }
            uploads.Selected.Update("cancelled");
            var moved = Directory.CreateTempSubdirectory();
            try
            {
                string replacement = Path.Combine(moved.FullName, Path.GetFileName(file));
                File.Move(file, replacement);
                await uploads.RepeatAsync(false, () => Task.FromResult<string?>(null));
                Check(handler.Uploads.Count == before, "Cancelled picker submitted a file");
                await uploads.RepeatAsync(false, () => Task.FromResult<string?>("invalid\nname.txt"));
                Check(uploads.Message == uploads.Text.Invalid && handler.Uploads.Count == before,
                    "Invalid multipart name must fail before repeating a transfer");
                await uploads.RepeatAsync(false, () => Task.FromResult<string?>(replacement));
                Check(handler.Uploads.Count == before + 1 && handler.Uploads.Last()["retry_id"] == previousId
                    && handler.Uploads.Last()["reason"] == uploads.Reason && uploads.Jobs.Last().Source?.Path == replacement,
                    "Retry must preserve origin and use the new path");
                uploads.Selected.Update("completed");
                await uploads.RepeatAsync(true, () => Task.FromResult<string?>(replacement));
                Check(handler.Uploads.Count == before + 2 && handler.Uploads.Last()["new_upload"] == "true"
                    && !handler.Uploads.Last().ContainsKey("retry_id"), "New upload must have a fresh identity");
            }
            finally { moved.Delete(recursive: true); }
            uploads.Dispose();
            uploads.UpdateState(state);
            Check(uploads.Empty && uploads.Token.IsCancellationRequested, "Closed queue accepted stale state");

            window.Content = new AuditView { DataContext = audit };
            await audit.RefreshAsync();
            Check(audit.Verification.Contains(audit.Text.Verified) && audit.Entries.Length == 1, "Audit");
            handler.RefuseVerification = true;
            await audit.RefreshAsync();
            Check(audit.Verification == "" && audit.Entries.Length == 1 && audit.Message.Length > 0, "Stale audit verification");
            window.UpdateLayout();
            Console.WriteLine("Document screens OK");
        }
        finally
        {
            window.Close();
            File.Delete(file);
        }
    }

    private sealed class DocumentsHandler : HttpMessageHandler
    {
        internal string Path = "", Query = "";
        internal bool Partial { get; set; }
        internal readonly Guid Revision = Guid.Parse("12345678-1234-1234-1234-123456789abc");
        internal readonly List<Dictionary<string, string>> Uploads = [];
        internal bool RefuseVerification;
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
                    revision_id = Revision, filename = "sample.txt", origins = Array.Empty<object>(), origins_total = 0
                }),
                _ when route.EndsWith(Revision.ToString()) => JsonSerializer.Serialize(new
                {
                    revision_id = Revision, filename = "test", stage = "done", publication = "published",
                    legal_status = "active", origins_total = 21, text = "sample"
                }),
                _ => """{"total":0,"items":[]}"""
            };
            return new(HttpStatusCode.OK) { Content = new StringContent(body) };
        }
    }
}
