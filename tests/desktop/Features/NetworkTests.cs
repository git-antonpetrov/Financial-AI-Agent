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

    /// <summary>Выбирает верхний наблюдаемый маршрут на общей линии с документированным.</summary>
    [Fact]
    public void ObservedLinkWinsOnOverlappingSegments()
    {
        var layout = new NetworkLayout(JsonSerializer.Deserialize<JsonElement>(SampleTopologyJson));
        var observed = layout.Links.Single(item => item.Route.Port == 443);
        var documented = layout.Links.Single(item => item.Route.Port == 80);
        layout.Links[layout.Links.IndexOf(documented)] = documented with { Points = observed.Points };
        Point midpoint = observed.Points.Zip(observed.Points.Skip(1),
            (a, b) => new Point((a.X + b.X) / 2, (a.Y + b.Y) / 2))
            .First(point => ReferenceEquals(layout.Hit(point, 1, true), observed));
        Assert.Same(observed, layout.Hit(midpoint, 1));
    }

    /// <summary>Прокладывает прямую вертикальную стрелку без петель между вертикально соседними узлами одной сети.</summary>
    [Fact]
    public void VerticallyAdjacentNodesUseStraightArrow()
    {
        var report = JsonSerializer.Deserialize<JsonElement>("""
            {
              "available":true,"tcp_status":"ok",
              "zones":[{"name":"runtime_pg_net","nodes":[
                {"id":"rt","container":"agent-runtime","network":"runtime_pg_net","state":"running","health":"healthy"},
                {"id":"pg","container":"postgres-db","network":"runtime_pg_net","state":"running","health":"healthy"}
              ]}],
              "routes":[
                {"from_id":"rt","to_id":"pg","port":5432,"observed":1,"expected":true,"from_network":"runtime_pg_net","to_network":"runtime_pg_net"}
              ]
            }
            """);
        var layout = new NetworkLayout(report);
        var link = Assert.Single(layout.Links);
        Assert.Equal(2, link.Points.Length);
        Assert.Equal(link.Points[0].X, link.Points[1].X);
        Assert.Equal(layout.Tiles["rt"].Bounds.Bottom, link.Points[0].Y);
        Assert.Equal(layout.Tiles["pg"].Bounds.Top, link.Points[1].Y);
    }

    /// <summary>Проверяет подсказку на связи интерфейсов и сохранение выбора при обновлении снимка.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void InterfaceLineHasLocalizedTooltip(bool english) => AvaloniaHeadlessFixture.Run(() =>
    {
        var report = JsonSerializer.Deserialize<JsonElement>("""
            {"available":true,"zones":[
                {"name":"edge_net","nodes":[{"id":"a","container":"api","network":"edge_net","state":"running"}]},
                {"name":"admin_net","nodes":[{"id":"b","container":"api","network":"admin_net","state":"running"}]}
            ],"routes":[]}
            """);
        var layout = new NetworkLayout(report);
        var path = Assert.Single(layout.Interfaces).Points;
        var point = path.Zip(path.Skip(1), (a, b) => new Point((a.X + b.X) / 2, (a.Y + b.Y) / 2))
            .First(p => layout.Hit(p, 1, true) is NetworkLayout.InterfaceLink);
        var map = new NetworkView();
        var window = new Window { Width = 950, Height = 740, Content = map };
        try
        {
            window.Show();
            map.SetLanguage(english);
            map.UpdateReport(report);
            window.UpdateLayout();
            var screen = new Point(point.X * map.Zoom + map.Offset.X, point.Y * map.Zoom + map.Offset.Y);
            window.MouseMove(screen);
            string expected = english ? "Interfaces of the same container: api" : "Интерфейсы одного контейнера: api";
            Assert.Equal(expected, ToolTip.GetTip(map)?.ToString());
            window.MouseDown(screen, MouseButton.Left);
            window.MouseUp(screen, MouseButton.Left);
            map.UpdateReport(report);
            Assert.Equal(expected, map.Details);
        }
        finally
        {
            window.Close();
        }
    });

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

            // Выбирает середину реального сегмента между карточками независимо от направления стрелки.
            var path = layout.Links.Single(link => link.Route.Port == 443).Points;
            Point lane = path.Zip(path.Skip(1), (a, b) => new Point((a.X + b.X) / 2, (a.Y + b.Y) / 2))
                .First(point => layout.Hit(point, 1) is NetworkLayout.Link { Route.Port: 443 });
            window.MouseMove(Screen(lane));
            string hint = ToolTip.GetTip(map)?.ToString() ?? "";
            Assert.Contains("443", hint);
            Assert.Contains(english ? "Request" : "Запрос", hint);

            window.KeyPressQwerty(PhysicalKey.Home, RawInputModifiers.None);
            window.KeyReleaseQwerty(PhysicalKey.Home, RawInputModifiers.None);
            Assert.Equal(previousZoom, map.Zoom);
            Assert.Equal(originalOffset, map.Offset);

            var filter = map.FindControl<CheckBox>("ObservedOnly")!;
            filter.IsChecked = true;
            map.UpdateReport(report);
            Assert.True(filter.IsChecked);
            Assert.Single(layout.Links, link => link.Route.Observed > 0);
            Assert.Equal(1, map.VisibleRouteCount);
            Assert.Equal(3, map.NodeCount);
            AvaloniaHeadlessFixture.Click(map, "ActualSize");
            Assert.Equal(1, map.Zoom);
            AvaloniaHeadlessFixture.Click(map, "FitMap");
            Assert.Equal(previousZoom, map.Zoom);
            filter.IsChecked = false;
            Assert.Equal(3, map.VisibleRouteCount);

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

    /// <summary>Проверяет отсутствие Stamp, выравнивание панели управления картой и фоновое обновление без Busy.</summary>
    [Fact]
    public Task NetworkToolbarRemovesStampAlignsControlsAndRunsBackgroundRefresh() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new TopologyShellHandler();
        using var api = new LocalApi(12456, "network-secret", () => true, handler);
        var map = new NetworkView();
        using var model = new NetworkMapViewModel(false, api, map.UpdateReport);
        map.DataContext = model;
        var window = new Window { Width = 960, Height = 640, Content = map };
        try
        {
            window.Show();
            bool busyChanged = false;
            model.PropertyChanged += (_, args) =>
            {
                if (args.PropertyName == nameof(PageViewModel.Busy)) busyChanged = true;
            };
            await model.LoadAsync(false, background: true);
            Assert.False(model.Busy);
            Assert.False(busyChanged);

            window.UpdateLayout();
            Assert.Null(map.FindControl<TextBlock>("Stamp"));

            var actualSize = map.FindControl<Button>("ActualSize")!;
            var fitMap = map.FindControl<Button>("FitMap")!;
            var observedOnly = map.FindControl<CheckBox>("ObservedOnly")!;
            var refreshMap = map.FindControl<Button>("RefreshMap")!;

            double CenterY(Control control) => control.TranslatePoint(new Point(0, control.Bounds.Height / 2), window)!.Value.Y;
            double LeftX(Control control) => control.TranslatePoint(new Point(0, 0), window)!.Value.X;

            double expectedY = CenterY(actualSize);
            Assert.True(Math.Abs(expectedY - CenterY(fitMap)) <= 3.0);
            Assert.True(Math.Abs(expectedY - CenterY(observedOnly)) <= 3.0);
            Assert.True(Math.Abs(expectedY - CenterY(refreshMap)) <= 3.0);
            Assert.True(LeftX(actualSize) < LeftX(fitMap));
            Assert.True(LeftX(fitMap) < LeftX(observedOnly));
            Assert.True(LeftX(observedOnly) < LeftX(refreshMap));
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет, что ручное обновление карты сети отменяет зависший фоновый тик и применяет свежий снимок.</summary>
    [Fact]
    public Task NetworkManualRefreshCancelsPendingBackgroundRefresh() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var entered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        bool cancelled = false;
        int updates = 0;
        using var handler = new BlockingTopologyHandler(entered, () => cancelled = true);
        using var api = new LocalApi(12456, "network-secret", () => true, handler);
        using var model = new NetworkMapViewModel(false, api, _ => updates++);

        Task bg = model.LoadAsync(false, background: true);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.False(model.Busy);

        await model.RefreshAsync();
        await bg.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(cancelled);
        Assert.Equal(1, updates);
    });

    /// <summary>Имитирует задержку фонового запроса топологии и быстрый ответ на ручное обновление.</summary>
    private sealed class BlockingTopologyHandler(TaskCompletionSource entered, Action onCancelled) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            if (string.IsNullOrEmpty(request.RequestUri!.Query))
            {
                entered.TrySetResult();
                try { await Task.Delay(Timeout.Infinite, token); }
                catch (OperationCanceledException)
                {
                    onCancelled();
                    throw;
                }
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(SampleTopologyJson, Encoding.UTF8, "application/json")
            };
        }
    }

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
                "/api/local/workstation" => """{"configured":true,"effective_location":"server","effective_model":"qwen3-vl-4b","models":[]}""",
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
