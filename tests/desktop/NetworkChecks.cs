using System.Diagnostics;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Проверяет карту на обезличенной топологии через события окна Avalonia.</summary>
internal static class NetworkChecks
{
    /// <summary>Измеряет открытие карты и проверяет жесты, обе локали и обновление снимка.</summary>
    internal static void Run()
    {
        foreach (string invalid in new[] { """{"available":true,"zones":[null],"routes":[]}""",
            """{"available":true,"zones":[],"routes":[null]}""" })
        {
            try
            {
                _ = new NetworkLayout(JsonSerializer.Deserialize<JsonElement>(invalid));
                throw new InvalidOperationException("Invalid topology accepted");
            }
            catch (JsonException) { }
        }
        var report = JsonSerializer.Deserialize<JsonElement>("""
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
            """);
        var map = new NetworkView();
        var window = new Window { Width = 800, Height = 480, Content = map };
        try
        {
            window.Show();
            foreach (bool english in new[] { false, true })
            {
                window.RequestedThemeVariant = english ? ThemeVariant.Dark : ThemeVariant.Light;
                map.SetLanguage(english);
                var timer = Stopwatch.StartNew();
                map.UpdateReport(report);
                using var frame = window.CaptureRenderedFrame() ?? throw new InvalidOperationException("Нет кадра карты");
                Console.WriteLine($"map {(english ? "EN" : "RU")} 3 nodes, 3 routes: {timer.Elapsed.TotalMilliseconds:F1} ms");
                if (map.NodeCount != 3 || map.RouteCount != 3) throw new InvalidOperationException("Потеря топологии");

                var layout = new NetworkLayout(report);
                var node = layout.Tiles["a"].Bounds.Center;
                var anchor = Screen(node);
                window.MouseMove(anchor);
                if (ToolTip.GetTip(map)?.ToString()?.Contains("api") != true)
                    throw new InvalidOperationException("Нет подсказки узла");
                double previous = map.Zoom;
                var originalOffset = map.Offset;
                window.MouseWheel(anchor, new Vector(0, 1));
                if (map.Zoom <= previous || ((Vector)(map.World(anchor) - node)).Length > 0.001)
                    throw new InvalidOperationException("Сместилась точка масштабирования");
                Vector shift = new(31, 24);
                var start = map.Offset;
                var grab = english ? anchor + new Vector(40, 0) : anchor;
                window.MouseDown(grab, MouseButton.Left);
                window.MouseMove(grab + shift, RawInputModifiers.LeftMouseButton);
                window.MouseUp(grab + shift, MouseButton.Left);
                if ((map.Offset - start - shift).Length > 0.001)
                    throw new InvalidOperationException("Не работает панорамирование");
                window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
                window.KeyReleaseQwerty(PhysicalKey.Enter, RawInputModifiers.None);
                if (map.Details?.Contains("api") != true) throw new InvalidOperationException("Выбор с клавиатуры");
                window.KeyPressQwerty(PhysicalKey.Escape, RawInputModifiers.None);
                window.KeyReleaseQwerty(PhysicalKey.Escape, RawInputModifiers.None);
                if (map.Details != null) throw new InvalidOperationException("Не снято выделение");
                var offset = map.Offset;
                double zoom = map.Zoom;
                map.UpdateReport(report);
                if (offset != map.Offset || zoom != map.Zoom) throw new InvalidOperationException("Позиция сброшена");
                var lane = layout.Links[0].Points[1];
                window.MouseMove(Screen(lane + new Vector(0, 30)));
                var hint = ToolTip.GetTip(map)?.ToString() ?? "";
                if (!hint.Contains("443") || !hint.Contains(english ? "Request" : "Запрос"))
                    throw new InvalidOperationException("Ошибка попадания по маршруту");
                window.KeyPressQwerty(PhysicalKey.Home, RawInputModifiers.None);
                window.KeyReleaseQwerty(PhysicalKey.Home, RawInputModifiers.None);
                if (map.Zoom != previous || map.Offset != originalOffset)
                    throw new InvalidOperationException("Клавиша Home не вернула обзор");
                map.UpdateReport(JsonSerializer.Deserialize<JsonElement>("""{"available":false,"zones":[],"routes":[]}"""));
                if (map.NodeCount != 0 || map.RouteCount != 0)
                    throw new InvalidOperationException("Старая карта при недоступном отчёте");
                map.UpdateReport(report);
                map.Clear();
                if (map.NodeCount != 0 || ToolTip.GetTip(map) != null)
                    throw new InvalidOperationException("Снимок не очищен");
            }
        }
        finally
        {
            window.Close();
        }

        // Преобразует координаты тестовой топологии в положение мыши в окне.
        Point Screen(Point world) => new(world.X * map.Zoom + map.Offset.X, world.Y * map.Zoom + map.Offset.Y);
    }
}
