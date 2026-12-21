using System.Net;
using System.Text;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет карту сети: разбор топологии, жесты, выбор маршрутов, границы и отсутствие внешней прокрутки.</summary>
public sealed class NetworkTests
{
    private const string SampleTopologyJson = """
        {
          "available":true,"tcp_status":"ok",
          "zones":[{"name":"test_net","nodes":[
            {"id":"a","container":"api","state":"running","health":"healthy"},
            {"id":"b","container":"store","state":"running","health":"healthy"}
          ]},{"name":null,"nodes":[{"id":"c","container":"offline","state":"exited","health":"none","fault":true}]}],
          "routes":[
            {"from_id":"a","to_id":"b","port":443,"observed":2,"expected":false,"ru":"Запрос","en":"Request"},
            {"from_id":"a","to_id":"b","port":80,"observed":0,"expected":true},
            {"from_id":"b","to_id":"c","observed":0,"expected":true}
          ]
        }
        """;

    [Theory]
    [InlineData("""{"available":true,"zones":[null],"routes":[]}""")]
    [InlineData("""{"available":true,"zones":[],"routes":[null]}""")]
    /// <summary>Отклоняет повреждённую топологию с пустыми элементами в зонах или маршрутах.</summary>
    public void RejectsMalformedTopologyJson(string invalidJson)
    {
        JsonElement element = JsonSerializer.Deserialize<JsonElement>(invalidJson);
        Assert.Throws<JsonException>(() => new NetworkLayout(element));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    /// <summary>Проверяет видимость узлов, выбор маршрутов, масштабирование, панорамирование, клавиатуру и сброс границ.</summary>
    public void TopologyNodesRoutesPanZoomKeyboardAndBounds(bool english) => AvaloniaHeadlessFixture.Run(() =>
    {
        JsonElement report = JsonSerializer.Deserialize<JsonElement>(SampleTopologyJson);
        var map = new NetworkView();
        var window = new Window { Width = 800, Height = 480, Content = map };
        try
        {
            window.Show();
            window.RequestedThemeVariant = english ? ThemeVariant.Dark : ThemeVariant.Light;
            map.SetLanguage(english);
            map.UpdateReport(report);
            window.UpdateLayout();
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Dispatcher.UIThread.RunJobs();

            using var frame = window.CaptureRenderedFrame();
            Assert.NotNull(frame);
            Assert.True(map.IsEffectivelyVisible);
            Assert.Equal(3, map.NodeCount);
            Assert.Equal(3, map.RouteCount);

            Point Screen(Point world) => new(world.X * map.Zoom + map.Offset.X, world.Y * map.Zoom + map.Offset.Y);

            var layout = new NetworkLayout(report);
            Point node = layout.Tiles["a"].Bounds.Center;
            Point anchor = Screen(node);
            window.MouseMove(anchor);
            Assert.Contains("api", ToolTip.GetTip(map)?.ToString() ?? "");

            double previousZoom = map.Zoom;
            Vector originalOffset = map.Offset;
            window.MouseWheel(anchor, new Vector(0, 1));
            Assert.True(map.Zoom > previousZoom);
            Assert.True(((Vector)(map.World(anchor) - node)).Length <= 0.001);

            Vector shift = new(31, 24);
            Vector start = map.Offset;
            Point grab = english ? anchor + new Vector(40, 0) : anchor;
            window.MouseDown(grab, MouseButton.Left);
            window.MouseMove(grab + shift, RawInputModifiers.LeftMouseButton);
            window.MouseUp(grab + shift, MouseButton.Left);
            Assert.True((map.Offset - start - shift).Length <= 0.001);

            window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.Enter, RawInputModifiers.None);
            Assert.Contains("api", map.Details ?? "");

            window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.Escape, RawInputModifiers.None);
            Assert.Null(map.Details);

            Vector offset = map.Offset;
            double zoom = map.Zoom;
            map.UpdateReport(report);
            Assert.Equal(offset, map.Offset);
            Assert.Equal(zoom, map.Zoom);

            Point lane = layout.Links[0].Points[1];
            window.MouseMove(Screen(lane + new Vector(0, 30)));
            string hint = ToolTip.GetTip(map)?.ToString() ?? "";
            Assert.Contains("443", hint);
            Assert.Contains(english ? "Request" : "Запрос", hint);

            window.KeyPressQwerty(PhysicalKey.Home, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.Home, RawInputModifiers.None);
            Assert.Equal(previousZoom, map.Zoom);
            Assert.Equal(originalOffset, map.Offset);

            map.UpdateReport(JsonSerializer.Deserialize<JsonElement>("""{"available":false,"zones":[],"routes":[]}"""));
            Assert.Equal(0, map.NodeCount);
            Assert.Equal(0, map.RouteCount);

            map.UpdateReport(report);
            map.Clear();
            Assert.Equal(0, map.NodeCount);
            Assert.Null(ToolTip.GetTip(map));
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Подтверждает отсутствие внешней прокрутки вокруг карты сети внутри главного окна Shell.</summary>
    public Task NetworkViewHasNoOuterScrollViewer() => AvaloniaHeadlessFixture.WithIsolatedProfileAsync(() =>
        AvaloniaHeadlessFixture.RunAsync(async () =>
        {
            using var handler = new TopologyShellHandler();
            var shell = new Shell(new LocalApi(12456, "network-secret", () => true, handler));
            try
            {
                shell.Show();
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);

                shell.Navigate(Route.Network);
                await AvaloniaHeadlessFixture.WaitIdleAsync(shell);
                shell.UpdateLayout();

                var page = shell.FindControl<ContentControl>("Page")!;
                var network = Assert.IsType<NetworkView>(page.Content);
                Assert.True(network.IsEffectivelyVisible);
                Assert.Equal(3, network.NodeCount);
                Assert.Equal(3, network.RouteCount);
                Assert.DoesNotContain(network.GetVisualAncestors(), ancestor => ancestor is ScrollViewer);
            }
            finally
            {
                shell.Close();
            }
        }));

    /// <summary>Имитирует локальный API для открытия страницы карты сети в Shell.</summary>
    private sealed class TopologyShellHandler : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string path = request.RequestUri!.AbsolutePath;
            if (path == "/ipc/events")
            {
                await Task.Delay(Timeout.Infinite, token);
                return new HttpResponseMessage(HttpStatusCode.OK);
            }
            string json = path switch
            {
                "/ipc/state" => """
                    {"authenticated":true,"instance_id":"net-test","session_id":"s1","sequence":1,"updated_at":"2026-12-01T00:00:00Z","jobs":[]}
                    """,
                "/api/local/monitoring" => """{"stale":false,"captured_at":"2026-12-01T00:00:00Z"}""",
                "/api/local/monitoring/topology" => SampleTopologyJson,
                "/api/local/agent-requests" => "[]",
                "/api/local/audit/logs" => """{"items":[]}""",
                _ => throw new InvalidOperationException($"Unexpected request: {path}")
            };
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            };
        }
    }
}
