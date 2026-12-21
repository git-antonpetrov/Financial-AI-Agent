using System.Net;
using System.Text;
using Avalonia.Controls;
using Avalonia.VisualTree;

namespace FinancialAdmin.Desktop;

/// <summary>Проверяет рабочие маршруты, локализацию, отказ и повтор через транспорт приложения.</summary>
internal static class MonitoringChecks
{
    internal static void Run()
    {
        foreach (bool english in new[] { false, true })
        {
            var handler = new ReportsHandler();
            using var api = new LocalApi(1, Guid.NewGuid().ToString(), () => true, handler);
            using var model = new MonitoringViewModel(english, api);
            var view = new MonitoringView { DataContext = model };
            var window = new Window { Width = 540, Height = 430, Content = view };
            try
            {
                window.Show();
                model.RefreshAsync().GetAwaiter().GetResult();
                window.UpdateLayout();
                if (model.Report is not RuntimeOverviewViewModel runtime || !runtime.Rows.Any(row => row.Title == "RAG"))
                    throw new InvalidOperationException("Runtime without Docker snapshot");
                var picker = view.FindControl<ComboBox>("SectionPicker")!;
                picker.SelectedIndex = 1;
                window.UpdateLayout();
                if (model.Report is not ResourceChartsViewModel resources || resources.Charts.Count != 4 ||
                    resources.Charts[2].Maximum != 1024 || resources.Charts[2].Samples.Single() != 512 ||
                    !view.GetVisualDescendants().OfType<ResourcePlot>().Any())
                    throw new InvalidOperationException("Missing chart or incorrect scale");
                picker.SelectedIndex = 2;
                if (model.Report is not ServicesViewModel { IsEmpty: true } || !model.Stamp.Contains(model.Text.Stale))
                    throw new InvalidOperationException("Missing stale indicator");
                picker.SelectedIndex = 3;
                window.UpdateLayout();
                view.FindControl<ComboBox>("ServiceFilter")!.SelectedIndex = 1;
                view.FindControl<ComboBox>("LevelFilter")!.SelectedIndex = 3;
                view.FindControl<Button>("ApplyFilters")!.Command!.Execute(null);
                if (!handler.Query.Contains("service=api%26x&level=error") ||
                    model.Report is not LogsViewModel logs || logs.Rows.Single().Details != model.Text.NoText)
                    throw new InvalidOperationException("Log filters or sanitized fallback");
                window.UpdateLayout();
                view.GetVisualDescendants().OfType<Expander>().Single().IsExpanded = true;
                model.RefreshAsync().GetAwaiter().GetResult();
                window.UpdateLayout();
                if (!view.GetVisualDescendants().OfType<Expander>().Single().IsExpanded)
                    throw new InvalidOperationException("Collapsed log after refresh");
                handler.Deny = true;
                model.RefreshAsync().GetAwaiter().GetResult();
                if (model.Report != null || string.IsNullOrEmpty(model.Message) || model.Message.Contains("PRIVATE"))
                    throw new InvalidOperationException("Access denied");
                handler.Deny = false;
                model.RefreshAsync().GetAwaiter().GetResult();
                if (!handler.Query.Contains("service=api%26x&level=error") || model.Report is not LogsViewModel)
                    throw new InvalidOperationException("Lost filters after retry");
                picker.SelectedIndex = 4;
                if (model.Report is not ChecksViewModel checks || checks.Rows.Single().Title != model.Text.Access)
                    throw new InvalidOperationException("RAG probe");
                picker.SelectedIndex = 5;
                if (model.Report is not CertificatesViewModel certificates || !certificates.Rows.Single().Warning)
                    throw new InvalidOperationException("Expiry warning");
                picker.SelectedIndex = 6;
                if (model.Report is not EnclaveViewModel enclave || enclave.Rows.Any(item => item.Title == model.Text.Allowed))
                    throw new InvalidOperationException("Unconfirmed manifest");
                int calls = handler.Calls;
                model.Dispose();
                model.RefreshAsync().GetAwaiter().GetResult();
                if (model.Report != null || handler.Calls != calls)
                    throw new InvalidOperationException("Inactive page sent a request");
            }
            finally
            {
                window.Close();
            }
        }
    }

    private sealed class ReportsHandler : HttpMessageHandler
    {
        internal string Query = "";
        internal int Calls;
        internal bool Deny;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Query = request.RequestUri!.Query;
            string data = request.RequestUri.AbsolutePath switch
            {
                "/api/local/monitoring" => """
                    "core":{"healthy":true,"subgraphs":[{"name":"rag"}]}
                    """,
                "/api/local/monitoring/resources" => """
                    "host":{"disk_used":null,"disk_total":null,"peak_rx_tx_bps":1024},
                    "units":{"network_rate":"bytes_per_second"},"history":[{"rx_bps":512}]
                    """,
                "/api/local/monitoring/services" => """
                    "items":[]
                    """,
                "/api/local/monitoring/logs" => """
                    "available_services":["api&x"],"items":[{"service":"api&x","level":"error","message":null}]
                    """,
                "/api/local/monitoring/checks" => """
                    "checks":[{"name":"RAG","status":"ok"}],"certificates":[{"name":"a","status":"expiring"}]
                    """,
                "/api/local/monitoring/enclave" => """
                    "isolation":{"manifest_verified":false,"allowed_connections":["a"]},"runtimes":[]
                    """,
                _ => throw new InvalidOperationException("Unexpected route")
            };
            string body = Deny ? """{"detail":"PRIVATE"}"""
                : """{"captured_at":null,"available":true,"stale":true,"status":"stale",""" + data + "}";
            return Task.FromResult(new HttpResponseMessage(Deny ? HttpStatusCode.Forbidden : HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, "application/json")
            });
        }
    }
}
