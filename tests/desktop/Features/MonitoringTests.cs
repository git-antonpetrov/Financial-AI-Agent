using System.Net;
using System.Text;
using Avalonia.Controls;
using Avalonia.VisualTree;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет обзор состояния соединения, легенду индикаторов и все разделы мониторинга.</summary>
public sealed class MonitoringTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    /// <summary>Отображает состояние подключения, сводку очереди и видимую легенду индикаторов на выбранном языке.</summary>
    public Task OverviewConnectionStatusAndHealthLegend(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var overview = new OverviewViewModel(english, api);
        var view = new OverviewView { DataContext = overview };
        var window = new Window { Width = 760, Height = 540, Content = view };
        try
        {
            window.Show();
            var state = new ApplicationState(
                "local",
                "session-1",
                1,
                DateTimeOffset.UtcNow,
                true,
                "admin",
                "superadmin",
                true,
                null,
                null,
                [new("j1", "processing"), new("j2", "done"), new("j3", "error")],
                new ApplicationState.ConnectionInfo("connected", LastSuccessAt: DateTimeOffset.UtcNow),
                new ApplicationState.RenewalInfo("current"));
            overview.UpdateState(state);
            await overview.RefreshAsync();
            window.UpdateLayout();

            var statusView = Assert.Single(view.GetVisualDescendants().OfType<ConnectionStatusView>());
            var labels = statusView.GetVisualDescendants().OfType<TextBlock>().Where(block => block.IsVisible).ToArray();
            Assert.Contains(labels, block => block.Text == overview.Text.Legend && !string.IsNullOrWhiteSpace(block.Text));
            Assert.Contains(overview.Text.Active, overview.Connection);
            Assert.Equal($"{overview.Text.Queue} · 1", overview.Queue);
            Assert.DoesNotContain(overview.Text.Unknown, overview.LastSuccess);
        }
        finally
        {
            window.Close();
        }
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    /// <summary>Проверяет ядро, ресурсы, службы, журналы с фильтрами, проверки, сертификаты, анклав и отказ 403.</summary>
    public Task MonitoringSectionsFiltersChartsAndAccessDenial(bool english) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new ReportsHandler();
        using var api = new LocalApi(1, "monitoring-secret", () => true, handler);
        using var model = new MonitoringViewModel(english, api);
        var view = new MonitoringView { DataContext = model };
        var window = new Window { Width = 540, Height = 430, Content = view };
        try
        {
            window.Show();
            await model.RefreshAsync();
            window.UpdateLayout();
            var runtime = Assert.IsType<RuntimeOverviewViewModel>(model.Report);
            Assert.Contains(runtime.Rows, row => row.Title == "RAG");

            var picker = view.FindControl<ComboBox>("SectionPicker")!;
            picker.SelectedIndex = 1;
            window.UpdateLayout();
            var resources = Assert.IsType<ResourceChartsViewModel>(model.Report);
            Assert.Equal(4, resources.Charts.Count);
            Assert.Equal(1024, resources.Charts[2].Maximum);
            Assert.Equal(512, Assert.Single(resources.Charts[2].Samples));
            Assert.Equal(120, resources.Meters[0].Segments);
            Assert.True(resources.Meters[0].High);
            Assert.True(resources.Meters[1].Missing);
            var traffic = resources.Groups[0];
            Assert.True(traffic.HasSamples);
            Assert.Contains("→", traffic.Caption);
            Assert.Contains("↓", traffic.Counters);
            Assert.Contains("↑", traffic.Counters);
            Assert.Equal(30, traffic.Columns);
            Assert.False(resources.Groups[1].HasSamples);
            Assert.Equal(model.Text.NoSamples, resources.Groups[1].Caption);
            Assert.NotEmpty(view.GetVisualDescendants().OfType<ResourcePlot>());

            picker.SelectedIndex = 2;
            var services = Assert.IsType<ServicesViewModel>(model.Report);
            Assert.True(services.IsEmpty);
            Assert.Contains(model.Text.Stale, model.Stamp);

            picker.SelectedIndex = 3;
            window.UpdateLayout();
            view.FindControl<ComboBox>("ServiceFilter")!.SelectedIndex = 1;
            view.FindControl<ComboBox>("LevelFilter")!.SelectedIndex = 3;
            view.FindControl<Button>("ApplyFilters")!.Command!.Execute(null);
            Assert.Contains("service=api%26x&level=error", handler.Query);
            var logs = Assert.IsType<LogsViewModel>(model.Report);
            Assert.Equal(model.Text.NoText, Assert.Single(logs.Rows).Details);

            window.UpdateLayout();
            Assert.Single(view.GetVisualDescendants().OfType<Expander>()).IsExpanded = true;
            await model.RefreshAsync();
            window.UpdateLayout();
            Assert.True(Assert.Single(view.GetVisualDescendants().OfType<Expander>()).IsExpanded);

            handler.Deny = true;
            await model.RefreshAsync();
            Assert.Null(model.Report);
            Assert.NotEmpty(model.Message);
            Assert.DoesNotContain("PRIVATE", model.Message, StringComparison.Ordinal);

            handler.Deny = false;
            await model.RefreshAsync();
            Assert.Contains("service=api%26x&level=error", handler.Query);
            Assert.IsType<LogsViewModel>(model.Report);

            picker.SelectedIndex = 4;
            var checks = Assert.IsType<ChecksViewModel>(model.Report);
            Assert.Equal(model.Text.Access, Assert.Single(checks.Rows).Title);

            picker.SelectedIndex = 3;
            Assert.Equal(model.Text.AllServices, model.SelectedService);
            Assert.Equal(model.Text.AllLevels, model.SelectedLevel);
            Assert.DoesNotContain("service=", handler.Query);
            Assert.DoesNotContain("level=", handler.Query);

            picker.SelectedIndex = 5;
            var certificates = Assert.IsType<CertificatesViewModel>(model.Report);
            Assert.True(Assert.Single(certificates.Rows).Warning);

            picker.SelectedIndex = 6;
            var enclave = Assert.IsType<EnclaveViewModel>(model.Report);
            Assert.DoesNotContain(enclave.Rows, item => item.Title == model.Text.Allowed);

            int calls = handler.Calls;
            model.Dispose();
            await model.RefreshAsync();
            Assert.Null(model.Report);
            Assert.Equal(calls, handler.Calls);
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Имитирует ответы маршрутов мониторинга и вспомогательных списков обзора.</summary>
    private sealed class ReportsHandler : HttpMessageHandler
    {
        internal string Query = "";
        internal int Calls;
        internal bool Deny;

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls++;
            Query = request.RequestUri!.Query;
            string path = request.RequestUri.AbsolutePath;
            if (path == "/api/local/agent-requests")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("[]", Encoding.UTF8, "application/json")
                });
            if (path == "/api/local/audit/logs")
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent("""{"items":[]}""", Encoding.UTF8, "application/json")
                });

            string data = path switch
            {
                "/api/local/monitoring" => """
                    "core":{"healthy":true,"subgraphs":[{"name":"rag"}]}
                    """,
                "/api/local/monitoring/resources" => """
                    "host":{"cpu_percent":85,"disk_used":null,"disk_total":null,"peak_rx_tx_bps":1024},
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
                _ => throw new InvalidOperationException($"Unexpected route: {path}")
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
