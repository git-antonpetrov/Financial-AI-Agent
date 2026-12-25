using System.Net;
using System.Text.Json;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Styling;
using Avalonia.VisualTree;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет каталог, фильтры реестра, карточку редакции, заявки агентов, выравнивание счётчика, очередь и аудит.</summary>
public sealed class DocumentTests
{
    /// <summary>Возвращает пробный каталог с нестандартным порядком моделей и ограниченным запасом ОЗУ.</summary>
    private sealed class ResourceHandler : HttpMessageHandler
    {
        /// <summary>Имитирует первичную диагностику и повторную проверку после освобождения памяти.</summary>
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var count = new { unit = "files", min = 1, max = 32, value = 3, editable = true };
            string location = request.Method == HttpMethod.Get ? "server" : "local";
            var payload = new
            {
                configured = false, effective_location = location, recommended_location = location,
                effective_model = "qwen3-vl-4b", message = "", limits = new { local = count, transfer = count },
                cores = 8, threads = 16, cpu = "CPU", sample_seconds = .019, ram_total = 16L << 30,
                ram_available = (location == "server" ? 3L : 8L) << 30, disk_free = 25L << 30, disk_total = 100L << 30,
                models = new[] { "qwen3-vl-8b-thinking", "qwen3-1.7b", "qwen3-vl-2b", "deepseek", "qwen3-vl-4b", "paddle" }.Select(id => new
                {
                    id, name = id, compatible = true, installed = false, size_bytes = 1L << 30, cancellable = false,
                    actions_local = Array.Empty<string>(), actions_server = Array.Empty<string>()
                })
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
                { Content = new StringContent(JsonSerializer.Serialize(payload)) });
        }
    }

    /// <summary>Проверяет значения шкал, переключение режима, порядок моделей и ввод ползунком.</summary>
    [Fact]
    public Task WorkstationResourceSliders() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var api = new LocalApi(12456, "test-secret", () => true, new ResourceHandler());
        using var station = new ProcessingSettingsViewModel(false, api, () => { });
        var view = new ProcessingSettingsView { DataContext = station };
        var window = new Window { Content = view, Width = 1100, Height = 860 };
        try
        {
            window.Show();
            await station.RefreshAsync();
            window.UpdateLayout();
            Assert.True(station.Passed);
            Assert.True(station.Remote);
            Assert.Empty(station.Description);
            Assert.Equal(.25, station.Gauges.Last().Fraction);
            Assert.Equal(new[] { "qwen3-vl-2b", "qwen3-vl-4b", "qwen3-vl-8b-thinking" }, station.Names);
            Assert.Equal(1, station.Index);
            await station.DiagnoseAsync();
            Assert.True(station.Local);
            Assert.Contains("ГиБ", station.Description);
            window.UpdateLayout();
            var slider = view.FindControl<Slider>("TransfersSlider")!;
            Assert.Equal(3, slider.Value);
            Assert.Single(slider.GetVisualDescendants().OfType<SegmentStrip>());
            var point = slider.TranslatePoint(new Point(slider.Bounds.Width * .75, 16), window)!.Value;
            window.MouseDown(point, MouseButton.Left);
            window.MouseUp(point, MouseButton.Left);
            Assert.InRange(station.Transfers.Read()!.Value, 23, 26);
            window.UpdateLayout();
            var thumb = slider.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.Thumb>().Single();
            var start = thumb.TranslatePoint(new Point(8, 10), window)!.Value;
            var end = slider.TranslatePoint(new Point(slider.Bounds.Width * .25, 16), window)!.Value;
            window.MouseDown(start, MouseButton.Left);
            window.MouseMove(end);
            window.MouseUp(end, MouseButton.Left);
            Assert.InRange(station.Transfers.Read()!.Value, 7, 10);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет заголовок диагностики, подпись, центрирование, отсутствие карточки CPU/GPU, цвет ползунков, равную высоту колонок и вынос кнопок.</summary>
    [Fact]
    public Task DiagnosticsHeaderLayoutNoHardwareCardAndAccentSliders() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var api = new LocalApi(12456, "test-secret", () => true, new ResourceHandler());
        using var ru = new ProcessingSettingsViewModel(false, api, () => { });
        using var en = new ProcessingSettingsViewModel(true, api, () => { });
        Assert.Equal("Диагностика устройства", ru.Title);
        Assert.Equal("Device diagnostics", en.Title);
        Assert.False(string.IsNullOrWhiteSpace(ru.Hint));
        Assert.False(string.IsNullOrWhiteSpace(en.Hint));

        var view = new ProcessingSettingsView { DataContext = ru };
        var window = new Window { Content = view, Width = 1100, Height = 860, RequestedThemeVariant = ThemeVariant.Dark };
        try
        {
            window.Show();
            await ru.RefreshAsync();
            window.UpdateLayout();

            var diagnostics = view.FindControl<DiagnosticsView>("DiagnosticsHeader")!;
            var headerBlock = diagnostics.FindControl<StackPanel>("HeaderBlock")!;
            var titleText = diagnostics.FindControl<TextBlock>("TitleText")!;
            var hintText = diagnostics.FindControl<TextBlock>("HintText")!;
            var repeatButton = diagnostics.FindControl<Button>("RepeatButton")!;
            var statusBadge = diagnostics.FindControl<Border>("StatusBadge")!;

            Assert.Equal("Диагностика устройства", titleText.Text);
            Assert.Equal(ru.Hint, hintText.Text);
            Assert.Contains("muted", hintText.Classes);
            Assert.DoesNotContain(diagnostics.GetVisualDescendants().OfType<Border>(), b => b.Classes.Contains("card"));

            Point headerCenter = headerBlock.TranslatePoint(new Point(0, headerBlock.Bounds.Height / 2), window)!.Value;
            Point repeatCenter = repeatButton.TranslatePoint(new Point(0, repeatButton.Bounds.Height / 2), window)!.Value;
            Point badgeCenter = statusBadge.TranslatePoint(new Point(0, statusBadge.Bounds.Height / 2), window)!.Value;
            Assert.True(Math.Abs(headerCenter.Y - repeatCenter.Y) <= 4.0,
                $"Кнопка Повторить не отцентрирована: header={headerCenter.Y:F1}, button={repeatCenter.Y:F1}.");
            Assert.True(Math.Abs(headerCenter.Y - badgeCenter.Y) <= 4.0,
                $"Бейдж статуса не отцентрирован: header={headerCenter.Y:F1}, badge={badgeCenter.Y:F1}.");

            var panels = view.FindControl<Grid>("Panels")!;
            double headerBottom = diagnostics.TranslatePoint(new Point(0, diagnostics.Bounds.Height), window)!.Value.Y;
            double panelsTop = panels.TranslatePoint(new Point(0, 0), window)!.Value.Y;
            Assert.True(panelsTop - headerBottom >= 20, $"Слишком малый отступ после заголовка: {panelsTop - headerBottom:F1}.");

            var resources = view.FindControl<Grid>("ResourcesPanel")!;
            var options = view.FindControl<Grid>("Options")!;
            var stationCard = view.FindControl<Border>("StationCard")!;
            double resourcesBottom = resources.TranslatePoint(new Point(0, resources.Bounds.Height), window)!.Value.Y;
            double optionsBottom = options.TranslatePoint(new Point(0, options.Bounds.Height), window)!.Value.Y;
            Assert.True(Math.Abs(resources.Bounds.Height - options.Bounds.Height) <= 1.5,
                $"Разная высота блоков: left={resources.Bounds.Height:F1}, right={options.Bounds.Height:F1}.");
            Assert.True(Math.Abs(resourcesBottom - optionsBottom) <= 1.5,
                $"Нижние границы блоков не совпадают: left={resourcesBottom:F1}, right={optionsBottom:F1}.");

            var laterButton = view.FindControl<Button>("LaterButton")!;
            var saveButton = view.FindControl<Button>("Save")!;
            Assert.True(laterButton.IsVisible);
            Assert.Equal(HorizontalAlignment.Left, laterButton.HorizontalAlignment);
            Assert.Equal(HorizontalAlignment.Right, saveButton.HorizontalAlignment);
            Assert.DoesNotContain(stationCard, laterButton.GetVisualAncestors());
            Assert.DoesNotContain(stationCard, saveButton.GetVisualAncestors());
            double saveTop = saveButton.TranslatePoint(new Point(0, 0), window)!.Value.Y;
            double laterTop = laterButton.TranslatePoint(new Point(0, 0), window)!.Value.Y;
            Assert.True(saveTop > optionsBottom);
            Assert.True(laterTop > resourcesBottom);

            foreach (var variant in new[] { ThemeVariant.Dark, ThemeVariant.Light })
            {
                window.RequestedThemeVariant = variant;
                window.UpdateLayout();
                Assert.True(window.TryFindResource("AccentBrush", variant, out object? accentObj));
                var expectedColor = Assert.IsAssignableFrom<ISolidColorBrush>(accentObj).Color;
                var sliders = stationCard.GetVisualDescendants().OfType<Slider>().ToArray();
                Assert.Equal(3, sliders.Length);
                foreach (var slider in sliders)
                {
                    var strip = slider.GetVisualDescendants().OfType<SegmentStrip>().Single();
                    Assert.Equal(expectedColor, Assert.IsAssignableFrom<ISolidColorBrush>(strip.Fill).Color);
                }
            }
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет кнопку переключения режима, её локализацию и стабильный состав карточки станции в обоих режимах.</summary>
    [Fact]
    public Task ModeSwitchButtonAndStableStationLayout() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var api = new LocalApi(12456, "test-secret", () => true, new ResourceHandler());
        using var ru = new ProcessingSettingsViewModel(false, api, () => { });
        using var en = new ProcessingSettingsViewModel(true, api, () => { });
        var view = new ProcessingSettingsView { DataContext = ru };
        var window = new Window { Content = view, Width = 1100, Height = 860 };
        try
        {
            window.Show();
            await ru.RefreshAsync();
            await en.RefreshAsync();
            window.UpdateLayout();

            Assert.Empty(view.GetVisualDescendants().OfType<RadioButton>());
            var switchButton = view.FindControl<Button>("ModeSwitch")!;
            var stationCard = view.FindControl<Border>("StationCard")!;
            Assert.Equal(HorizontalAlignment.Stretch, switchButton.HorizontalAlignment);
            Assert.False(ru.Local);
            Assert.Equal("Переключить на локальный режим", switchButton.Content);
            Assert.Equal("Switch to local", en.SwitchModeLabel);

            int remoteButtons = stationCard.GetVisualDescendants().OfType<Button>()
                .Count(b => b.GetType() == typeof(Button) && b.IsVisible);
            int remoteSliders = stationCard.GetVisualDescendants().OfType<Slider>().Count(s => s.IsVisible);
            int remoteChecks = stationCard.GetVisualDescendants().OfType<CheckBox>().Count(c => c.IsVisible);
            Assert.Equal(1, remoteButtons);
            Assert.Equal(3, remoteSliders);
            Assert.Equal(0, remoteChecks);
            var note = view.FindControl<TextBlock>("StationNote")!;
            Assert.True(note.IsVisible);
            Assert.Equal("При выборе локального распознавания на эту станцию будет установлена модель для распознавания.", note.Text);
            Assert.Equal("If you choose local recognition, a recognition model will be installed on this workstation.", en.StationNote);

            switchButton.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            window.UpdateLayout();
            Assert.True(ru.Local);
            Assert.Equal("Переключить на сервер", switchButton.Content);
            en.ToggleMode();
            Assert.Equal("Switch to server", en.SwitchModeLabel);

            Assert.True(note.IsVisible);
            Assert.Equal(remoteButtons, stationCard.GetVisualDescendants().OfType<Button>()
                .Count(b => b.GetType() == typeof(Button) && b.IsVisible));
            Assert.Equal(remoteSliders, stationCard.GetVisualDescendants().OfType<Slider>().Count(s => s.IsVisible));
            Assert.Equal(remoteChecks, stationCard.GetVisualDescendants().OfType<CheckBox>().Count(c => c.IsVisible));
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет форматирование коротких имён моделей и fallback для нестандартных имён.</summary>
    [Theory]
    [InlineData("qwen3-vl-2b", "Qwen3 VL 2B Instruct Q4_K_M", "Qwen 3 VL 2B")]
    [InlineData("qwen3-vl-4b", "Qwen3 VL 4B Instruct Q4_K_M", "Qwen 3 VL 4B")]
    [InlineData("qwen3-vl-8b-instruct", "Qwen3 VL 8B Instruct Q4_K_M", "Qwen 3 VL 8B Instruct")]
    [InlineData("qwen3-vl-8b-thinking", "Qwen3 VL 8B Thinking Q4_K_M", "Qwen 3 VL 8B Thinking")]
    [InlineData("qwen3-14b", "Qwen3 14B Q8_0", "Qwen 3 14B")]
    [InlineData("qwen2.5-3b", "qwen2.5-3b-q4_k_m", "Qwen 2.5 3B")]
    [InlineData("custom", "Llama 3.1 8B Q4_K_M", "Llama 3.1 8B")]
    public void ShortModelNameFormattingAndFallback(string id, string name, string expected)
    {
        Assert.Equal(expected, ProcessingSettingsViewModel.FormatShortModelName(id, name));
    }

    /// <summary>Проверяет обычную подпись ползунка модели и её динамическое обновление на русском и английском.</summary>
    [Fact]
    public Task DynamicModelSliderLabelMatchesOtherSliders() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var api = new LocalApi(12456, "test-secret", () => true, new ResourceHandler());
        using var ru = new ProcessingSettingsViewModel(false, api, () => { });
        using var en = new ProcessingSettingsViewModel(true, api, () => { });
        var view = new ProcessingSettingsView { DataContext = ru };
        var window = new Window { Content = view, Width = 1100, Height = 860 };
        try
        {
            window.Show();
            await ru.RefreshAsync();
            await en.RefreshAsync();
            window.UpdateLayout();

            var packages = view.GetVisualDescendants().OfType<ModelPackagesView>().Single();
            var label = packages.FindControl<TextBlock>("ModelTitle")!;
            Assert.DoesNotContain("h2", label.Classes);
            Assert.Equal("Модель коррекции (Qwen 3 VL 4B)", label.Text);

            ru.Index = 0;
            window.UpdateLayout();
            Assert.Equal("Модель коррекции (Qwen 3 VL 2B)", label.Text);

            ru.Index = 2;
            window.UpdateLayout();
            Assert.Equal("Модель коррекции (Qwen 3 VL 8B Thinking)", label.Text);

            Assert.Equal("Correction model (Qwen 3 VL 4B)", en.ModelLabel);
            en.Index = 0;
            Assert.Equal("Correction model (Qwen 3 VL 2B)", en.ModelLabel);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет отсутствие локального баннера в RequestsView и автоскрытие верхнего тоста в ApprovalDialog без сдвига контента.</summary>
    [Fact]
    public Task RequestsAndApprovalErrorBannersDoNotShiftContent() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var requests = new RequestsViewModel(false, api);
        var requestsView = new RequestsView { DataContext = requests };
        var window = new Window { Width = 900, Height = 640, Content = requestsView };
        try
        {
            window.Show();
            await requests.RefreshAsync();
            window.UpdateLayout();

            var content = requestsView.FindControl<Grid>("RequestsContent")!;
            Assert.Null(requestsView.FindControl<Border>("RequestsNotice"));
            double beforeY = content.TranslatePoint(new Point(0, 0), window)!.Value.Y;

            requests.Message = "Ошибка обработки";
            window.UpdateLayout();
            Assert.Equal(beforeY, content.TranslatePoint(new Point(0, 0), window)!.Value.Y, 1);

            requests.Batch = [requests.Rows[0]];
            var dialog = new ApprovalDialog { DataContext = requests };
            Assert.Equal(TimeSpan.FromMilliseconds(2500), dialog.ToastDuration);
            dialog.ToastDuration = TimeSpan.FromMilliseconds(120);
            dialog.ToastFadeDuration = TimeSpan.FromMilliseconds(35);
            window.Content = dialog;
            window.UpdateLayout();

            var approvalContent = dialog.FindControl<Grid>("ApprovalContent")!;
            var approvalNotice = dialog.FindControl<Border>("ApprovalNotice")!;
            var warning = dialog.FindControl<TextBlock>("Warning")!;
            double dialogBeforeY = approvalContent.TranslatePoint(new Point(0, 0), window)!.Value.Y;

            dialog.ShowToast("Ошибка согласования");
            await AvaloniaHeadlessFixture.WaitOpacityAsync(approvalNotice, 1);
            window.UpdateLayout();
            Assert.Equal("Ошибка согласования", warning.Text);
            Assert.Equal(1, approvalNotice.Opacity, 2);
            Assert.True(approvalNotice.IsHitTestVisible);
            Assert.Equal(dialogBeforeY, approvalContent.TranslatePoint(new Point(0, 0), window)!.Value.Y, 1);

            await AvaloniaHeadlessFixture.WaitOpacityAsync(approvalNotice, 0);
            Assert.Equal(0, approvalNotice.Opacity, 2);
            Assert.False(approvalNotice.IsHitTestVisible);
        }
        finally { window.Close(); }
    });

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
            Assert.DoesNotContain("q=", handler.Path);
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
            catalog.From = "2026-12-01T00:00:00Z";
            catalog.Until = "2026-12-31T23:59:59Z";
            await catalog.LoadAsync(CatalogMode.Registry);
            Assert.True(catalog.IsRegistry);
            Assert.Contains("uploaded_by=a%26b", handler.Path);
            Assert.Contains("request_id=17", handler.Path);
            Assert.Contains("agent_name=bank", handler.Path);
            Assert.Contains("has_justification=true", handler.Path);
            Assert.Contains("source_type=agent_request", handler.Path);
            Assert.Contains("uploaded_from=", handler.Path);
            Assert.Contains("uploaded_to=", handler.Path);
            await catalog.ResetAsync();
            Assert.Equal("/api/local/documents/registry?limit=20&offset=0", handler.Path);
            Assert.Equal(0, catalog.Source);
            Assert.Equal(0, catalog.Agent);
            Assert.Equal(0, catalog.Justified);
            Assert.Empty(catalog.Request);
            Assert.Empty(catalog.Uploader);
            Assert.Empty(catalog.From);
            Assert.Empty(catalog.Until);
            Assert.Equal("a & b", catalog.Query);
            await catalog.LoadAsync(CatalogMode.Catalog);
            await catalog.ResetAsync();
            Assert.Equal("/api/local/documents?limit=20&offset=0", handler.Path);
            Assert.Empty(catalog.Query);
            Assert.Equal(0, catalog.Status);
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Передаёт фильтр legal_status каталога, ищет без q в URL и открывает карточку по revision_id.</summary>
    public Task CatalogStatusFiltersSearchResetAndRevisionCard() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        string? lastPath = null;
        string? lastBody = null;
        using var handler = new RequestCaptureHandler((method, path, body) =>
        {
            lastPath = path;
            lastBody = body;
            if (path.StartsWith($"/api/local/documents/registry/{revisionId:D}"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = revisionId,
                    filename = "policy.pdf",
                    publication = "published",
                    legal_status = "applicable",
                    origins_total = 0,
                    origins = Array.Empty<object>(),
                    text = "sample"
                });
            string legalStatus = path.Contains("status=informational") ? "informational"
                : path.Contains("status=not_applicable") ? "not_applicable"
                : "applicable";
            bool nextPage = path.Contains("offset=20");
            string filename = body != null && body.Contains("policy") ? "found.pdf"
                : nextPage ? $"{legalStatus}-page2.pdf" : $"{legalStatus}.pdf";
            return JsonSerializer.Serialize(new
            {
                total = 21,
                items = new[]
                {
                    new
                    {
                        revision_id = revisionId,
                        document_id = "11111111-2222-3333-4444-555555555555",
                        filename,
                        file_hash = "abc123",
                        created_at = "2026-12-01T00:00:00Z",
                        published_at = "2026-12-02T00:00:00Z",
                        publication = "published",
                        legal_status = legalStatus
                    }
                }
            });
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 900, Height = 720, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Catalog);
            window.UpdateLayout();
            Assert.Equal("/api/local/documents?limit=20&offset=0", lastPath);
            Assert.Equal("Имя, категория или хеш", catalog.Text.Query);
            Assert.Equal(new[] { "Все", "Применяется", "Справочный материал", "Не применяется" },
                catalog.StatusFilters.Select(filter => filter.Label).ToArray());
            Assert.Contains(catalogView.GetVisualDescendants().OfType<TextBlock>(),
                block => block.IsEffectivelyVisible && block.Text == catalog.Text.Query);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Find);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Reset);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Back);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Next);

            var row = Assert.Single(catalog.Rows);
            Assert.Equal("applicable.pdf", row.Title);
            Assert.Equal("abc123", row.Hash);
            Assert.Equal(revisionId, row.Revision);
            Assert.True(row.IsRevision);
            Assert.Contains("2026-12-02T00:00:00Z", row.Description);
            Assert.Contains("2026-12-01T00:00:00Z", row.Description);
            Assert.Equal(catalog.Text.DocumentStatus("applicable"), row.Status);
            Assert.True(row.Completed);
            Assert.False(row.CanCancel);
            var details = catalogView.GetVisualDescendants().OfType<Button>()
                .Single(button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Details);
            details.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            await WaitUntil(() => catalog.ShowingDetails, "Карточка каталога не открыла редакцию.");
            Assert.StartsWith($"/api/local/documents/registry/{revisionId:D}", lastPath);
            await catalog.CloseDetailsAsync();
            await catalog.LoadAsync(CatalogMode.Catalog);
            window.UpdateLayout();
            await WaitUntil(() => catalogView.GetVisualDescendants().OfType<Button>()
                    .Any(button => button.IsEffectivelyVisible && button.Content?.ToString() == "Применяется"),
                "Чипы каталога не вернулись после карточки.");

            foreach (var (index, status) in new[]
            {
                (1, "applicable"), (2, "informational"), (3, "not_applicable")
            })
            {
                catalog.Status = index;
                await catalog.LoadAsync(CatalogMode.Catalog);
                Assert.Equal($"/api/local/documents?limit=20&offset=0&status={status}", lastPath);
                var filtered = Assert.Single(catalog.Rows);
                Assert.Equal($"{status}.pdf", filtered.Title);
                Assert.Equal(catalog.Text.DocumentStatus(status), filtered.Status);
                Assert.Equal(status is "applicable" or "informational", filtered.Completed);
            }

            catalog.Query = "policy";
            catalog.Status = 2;
            ClickVisible(catalogView, catalog.Text.Find);
            await WaitUntil(() => lastPath == "/api/local/documents/search?limit=20&offset=0&status=informational",
                "Поиск каталога не отправил POST без q в URL.");
            Assert.DoesNotContain("q=", lastPath);
            Assert.Equal("policy", JsonSerializer.Deserialize<JsonElement>(lastBody!).GetProperty("q").GetString());
            Assert.Equal("found.pdf", Assert.Single(catalog.Rows).Title);

            ClickVisible(catalogView, catalog.Text.Next);
            await WaitUntil(() => lastPath == "/api/local/documents/search?limit=20&offset=20&status=informational",
                "Каталог не сохранил поиск и статус на следующей странице.");
            Assert.Equal("found.pdf", Assert.Single(catalog.Rows).Title);
            ClickVisible(catalogView, catalog.Text.Back);
            await WaitUntil(() => lastPath == "/api/local/documents/search?limit=20&offset=0&status=informational",
                "Каталог не вернул предыдущую страницу поиска.");

            ClickVisible(catalogView, catalog.Text.Reset);
            await WaitUntil(() => lastPath == "/api/local/documents?limit=20&offset=0",
                "Сброс каталога не очистил фильтры.");
            Assert.Empty(catalog.Query);
            Assert.Equal(0, catalog.Status);
            Assert.Equal("applicable.pdf", Assert.Single(catalog.Rows).Title);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет расположение кнопки карточки редакции правее хеша в нижней строке карточки каталога.</summary>
    [Theory]
    [InlineData("abc123", 900)]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 900)]
    [InlineData("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", 480)]
    public Task CatalogCardFooterAlignsDetailsButtonWithHash(string fileHash, double windowWidth) => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        using var handler = new RequestCaptureHandler((_, _, _) => JsonSerializer.Serialize(new
        {
            total = 1,
            items = new[]
            {
                new
                {
                    revision_id = revisionId,
                    document_id = "11111111-2222-3333-4444-555555555555",
                    filename = "policy.pdf",
                    file_hash = fileHash,
                    created_at = "2026-12-01T00:00:00Z",
                    published_at = "2026-12-02T00:00:00Z",
                    publication = "published",
                    legal_status = "applicable"
                }
            }
        }));
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = windowWidth, Height = 720, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Catalog);
            window.UpdateLayout();

            var hashBlock = catalogView.GetVisualDescendants().OfType<SelectableTextBlock>()
                .Single(block => block.IsEffectivelyVisible && block.Text == fileHash);
            var detailsButton = catalogView.GetVisualDescendants().OfType<Button>()
                .Single(button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Details);
            var card = detailsButton.GetVisualAncestors().OfType<Border>()
                .First(border => border.Classes.Contains("card"));

            Point hashPos = hashBlock.TranslatePoint(new Point(0, 0), window)!.Value;
            Point detailsPos = detailsButton.TranslatePoint(new Point(0, 0), window)!.Value;
            Point cardPos = card.TranslatePoint(new Point(0, 0), window)!.Value;

            double hashRight = hashPos.X + hashBlock.Bounds.Width;
            double hashBottom = hashPos.Y + hashBlock.Bounds.Height;
            double detailsRight = detailsPos.X + detailsButton.Bounds.Width;
            double detailsBottom = detailsPos.Y + detailsButton.Bounds.Height;
            double cardRight = cardPos.X + card.Bounds.Width;

            Assert.True(hashBlock.Bounds.Width > 0 && hashBlock.Bounds.Height > 0);
            Assert.True(detailsButton.Bounds.Width > 0 && detailsButton.Bounds.Height > 0);
            Assert.True(detailsPos.X >= hashRight,
                $"Кнопка деталей перекрывает хеш: detailsX={detailsPos.X:F1}, hashRight={hashRight:F1}.");
            Assert.True(detailsRight <= cardRight + 1.0,
                $"Кнопка деталей вышла за правый край карточки: detailsRight={detailsRight:F1}, cardRight={cardRight:F1}.");
            Assert.True(detailsBottom > hashPos.Y && hashBottom > detailsPos.Y,
                $"Кнопка деталей не на одном уровне с хешем: details=[{detailsPos.Y:F1}..{detailsBottom:F1}], hash=[{hashPos.Y:F1}..{hashBottom:F1}].");
            Assert.True(detailsBottom >= hashBottom - 1.0,
                $"Кнопка деталей висит выше нижней границы хеша: detailsBottom={detailsBottom:F1}, hashBottom={hashBottom:F1}.");
        }
        finally { window.Close(); }
    });

    [Fact]
    /// <summary>Передаёт каждый фильтр истории и меняет выборку мока по этому параметру.</summary>
    public Task RegistryEachFilterChangesRequestAndSelection() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        string? lastPath = null;
        using var handler = new RequestCaptureHandler((_, path, _) =>
        {
            lastPath = path;
            string filename = path.Contains("source_type=manual") ? "manual.pdf"
                : path.Contains("agent_name=bank") ? "bank.pdf"
                : path.Contains("request_id=17") ? "request.pdf"
                : path.Contains("has_justification=true") ? "justified.pdf"
                : path.Contains("uploaded_by=admin") ? "uploader.pdf"
                : path.Contains("uploaded_from=") && path.Contains("uploaded_to=") ? "range.pdf"
                : path.Contains("uploaded_from=") ? "from.pdf"
                : path.Contains("uploaded_to=") ? "until.pdf"
                : "all.pdf";
            return JsonSerializer.Serialize(new
            {
                total = 1,
                items = new[]
                {
                    new
                    {
                        revision_id = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
                        filename,
                        status = "completed",
                        publication = "published"
                    }
                }
            });
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 900, Height = 720, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Registry);
            Assert.Equal("/api/local/documents/registry?limit=20&offset=0", lastPath);
            Assert.Equal("all.pdf", Assert.Single(catalog.Rows).Title);
            Assert.Equal(7, catalogView.FindControl<WrapPanel>("RegistryFiltersPanel")!.Children.Count);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Find);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Reset);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Back);
            Assert.Contains(catalogView.GetVisualDescendants().OfType<Button>(),
                button => button.IsEffectivelyVisible && button.Content?.ToString() == catalog.Text.Next);

            async Task Check(Action apply, string marker, string filename)
            {
                catalog.Source = catalog.Agent = catalog.Justified = 0;
                catalog.Request = catalog.Uploader = catalog.From = catalog.Until = "";
                apply();
                ClickVisible(catalogView, catalog.Text.Find);
                await WaitUntil(() => lastPath != null && lastPath.Contains(marker),
                    $"Фильтр истории не передал {marker}.");
                Assert.Equal(filename, Assert.Single(catalog.Rows).Title);
            }

            await Check(() => catalog.Source = 1, "source_type=manual", "manual.pdf");
            await Check(() => catalog.Agent = 2, "agent_name=bank", "bank.pdf");
            await Check(() => catalog.Request = "17", "request_id=17", "request.pdf");
            await Check(() => catalog.Justified = 1, "has_justification=true", "justified.pdf");
            await Check(() => catalog.Uploader = "admin", "uploaded_by=admin", "uploader.pdf");
            await Check(() => catalog.From = "2026-12-01T00:00:00Z", "uploaded_from=", "from.pdf");
            await Check(() => catalog.Until = "2026-12-31T23:59:59Z", "uploaded_to=", "until.pdf");
        }
        finally { window.Close(); }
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
            Assert.Equal("sample.txt", catalog.Filename);
            Assert.Equal("sample.txt", catalog.Heading);
            Assert.Equal(2, catalog.StatusRows.Length);
            Assert.All(catalog.StatusRows, row => Assert.Equal(catalog.Text.Empty, row.Value));
            Assert.False(catalog.HasOriginPagination);
            Assert.Equal(catalog.Text.Empty, Assert.Single(catalog.Fields).Value);

            handler.Partial = false;
            await catalog.ShowRevisionAsync(handler.Revision);
            Assert.True(catalog.ShowingDetails);
            Assert.True(catalog.HasOriginPagination);
            Assert.True(catalog.Later);
            var recognized = Assert.Single(catalog.Fields, field => field.Name == catalog.Text.Text);
            Assert.Equal("sample", recognized.Value);
            Assert.True(recognized.Expanded);
            Assert.DoesNotContain(catalog.Fields, field => field.Name is "Структура" or "Качество" or "Покрытие текста по страницам");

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

            uploads.Selected = uploads.Jobs.First();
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
                Assert.Equal(replacement, uploads.Jobs.First().Source?.Path);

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
    /// <summary>Показывает новые задания сеанса сверху и не переворачивает очередь при повторном снимке.</summary>
    public Task SessionQueueShowsNewestJobsFirst() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var uploads = new UploadFormViewModel(false, api);
        string older = Guid.NewGuid().ToString();
        string newer = Guid.NewGuid().ToString();
        string file = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(file, "newest-first payload");
            var snapshot = new ApplicationState("instance", "session", 1, DateTimeOffset.UtcNow, true,
                null, null, null, null, null, [new(older, "done"), new(newer, "processing")]);
            uploads.UpdateState(snapshot);
            Assert.Equal(new[] { newer, older }, uploads.Jobs.Select(job => job.Id));

            uploads.UpdateState(snapshot);
            Assert.Equal(new[] { newer, older }, uploads.Jobs.Select(job => job.Id));

            uploads.Select([file]);
            uploads.Reason = "обоснование";
            await uploads.SendAsync();
            Assert.Equal(3, uploads.Jobs.Count);
            Assert.Equal(Path.GetFileName(file), uploads.Jobs[0].Title);
            Assert.Equal(newer, uploads.Jobs[1].Id);
            Assert.Equal(older, uploads.Jobs[2].Id);

            uploads.UpdateState(new ApplicationState("instance", "session", 2, DateTimeOffset.UtcNow, true,
                null, null, null, null, null,
                [new(older, "done"), new(newer, "processing"), new(uploads.Jobs[0].Id, "queued")]));
            Assert.Equal(Path.GetFileName(file), uploads.Jobs[0].Title);
            Assert.Equal(newer, uploads.Jobs[1].Id);
            Assert.Equal(older, uploads.Jobs[2].Id);
        }
        finally
        {
            File.Delete(file);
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

            handler.RefuseVerification = false;
            handler.RefuseAuditLogs = true;
            await audit.RefreshAsync();
            Assert.Contains(audit.Text.Verified, audit.Verification);
            Assert.Empty(audit.Entries);
            Assert.NotEmpty(audit.Message);

            bool expired = false;
            audit.Expired += () => expired = true;
            handler.RefuseVerification = true;
            handler.UnauthorizedAuditLogs = true;
            await audit.RefreshAsync();
            Assert.True(expired);
            Assert.Equal(DesktopText.For(true).SessionDenied, audit.Message);
            window.UpdateLayout();
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Проверяет удаление счётчика диапазона, лишних подсказок, поля комментария и выравнивание фильтров реестра.</summary>
    [Fact]
    public Task CatalogUploadAndRequestsRemoveRedundantHintsAndAlignFilters() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        using var uploads = new UploadFormViewModel(false, api);
        using var requests = new RequestsViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 1100, Height = 700, Content = catalogView };
        try
        {
            window.Show();
            foreach (var mode in new[] { CatalogMode.Catalog, CatalogMode.Registry })
            {
                await catalog.LoadAsync(mode);
                window.UpdateLayout();
                Assert.DoesNotContain(catalogView.GetVisualDescendants().OfType<TextBlock>(),
                    block => block.IsVisible && block.Text == catalog.Range);
            }

            var modeTabs = catalogView.GetVisualDescendants().OfType<WrapPanel>().First()
                .Children.OfType<Button>().Select(button => button.Content?.ToString()).ToArray();
            Assert.Equal("История", catalog.Text.History);
            Assert.Equal("History", new DocumentText(true).History);
            Assert.Equal("Редакции", catalog.Text.Versions);
            Assert.Equal(new[] { catalog.Text.Catalog, catalog.Text.History }, modeTabs);

            await catalog.LoadAsync(CatalogMode.Registry);
            window.UpdateLayout();
            var filtersPanel = catalogView.FindControl<WrapPanel>("RegistryFiltersPanel")!;
            Assert.Equal(7, filtersPanel.Children.Count);
            Assert.All(filtersPanel.Children.OfType<Control>(), control => Assert.True(control.MinWidth >= 156));

            var uploadView = new UploadFormView { DataContext = uploads };
            window.Content = uploadView;
            uploads.ToggleReason();
            window.UpdateLayout();
            Assert.Null(uploadView.FindControl<TextBox>("CommentField"));
            Assert.DoesNotContain(uploadView.GetVisualDescendants().OfType<ListBox>(),
                box => Avalonia.Automation.AutomationProperties.GetName(box) == uploads.Text.Agent);
            Assert.Contains(uploadView.GetVisualDescendants().OfType<TextBlock>(),
                block => block.Text == uploads.Text.UploadFilesTitle);

            var requestsView = new RequestsView { DataContext = requests };
            window.Content = requestsView;
            await requests.RefreshAsync();
            window.UpdateLayout();
        }
        finally
        {
            window.Close();
        }
    });

    /// <summary>Показывает текущую модель локальной очереди при повторе каскада и не откатывает прогресс.</summary>
    [Fact]
    public void UploadJobProcessingShowsRepeatedCascadeStage()
    {
        var jobRu = new UploadJob("job-repeat", "queued", false);
        var jobEn = new UploadJob("job-repeat-en", "queued", true);
        JsonElement Event(object payload) => JsonSerializer.Deserialize<JsonElement>(JsonSerializer.Serialize(payload));
        void ApplyBoth(object payload)
        {
            var ev = Event(payload);
            jobRu.ApplyProgress(ev);
            jobEn.ApplyProgress(ev);
        }

        ApplyBoth(new { status = "processing", message = "validation" });
        ApplyBoth(new { status = "processing", message = "paddle" });
        ApplyBoth(new { status = "processing", message = "deepseek" });
        ApplyBoth(new { status = "processing", message = "qwen" });
        Assert.Equal("Qwen", jobRu.StageLabel);
        Assert.Equal("Qwen", jobEn.StageLabel);
        double afterQwen = jobRu.Progress;
        Assert.Equal(86, afterQwen);

        ApplyBoth(new { status = "processing", message = "paddle" });
        Assert.Equal("PaddleOCR", jobRu.StageLabel);
        Assert.Equal("PaddleOCR", jobEn.StageLabel);
        Assert.True(jobRu.Progress >= afterQwen);
        Assert.True(jobEn.Progress >= afterQwen);
    }

    /// <summary>Проверяет сегментный прогресс по этапам, отображение ошибок, отсутствие технических строк, внутреннего скролла и зелёного выделения.</summary>
    [Fact]
    public Task UploadJobProgressDeduplicatesStagesAndFormatsStructuredRows() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("11111111-2222-3333-4444-555555555555");
        var jobRu = new UploadJob("job-1", "queued", false)
        {
            Source = new UploadSource("C:/docs/report.pdf", null, "", "ru", "")
        };
        var jobEn = new UploadJob("job-2", "queued", true)
        {
            Source = new UploadSource("C:/docs/report.pdf", "bank", "", "en", "")
        };
        Assert.Equal("report.pdf", jobRu.Title);
        Assert.Equal("report.pdf", jobEn.Title);
        Assert.Equal(8, jobRu.Progress);
        Assert.True(jobRu.Indeterminate);
        JsonElement Event(object payload) => JsonSerializer.Deserialize<JsonElement>(JsonSerializer.Serialize(payload));

        void ApplyBoth(object payload)
        {
            var ev = Event(payload);
            jobRu.ApplyProgress(ev);
            jobEn.ApplyProgress(ev);
        }

        ApplyBoth(new { status = "processing", message = "validation", result = new { stage = "validation" } });
        Assert.Equal(12, jobRu.Progress);
        Assert.False(jobRu.Indeterminate);
        Assert.Equal("Проверка файла", jobRu.StageLabel);
        Assert.Equal("Checking file", jobEn.StageLabel);

        ApplyBoth(new { status = "processing", message = "paddle", result = new { stage = "paddle" } });
        Assert.Equal(38, jobRu.Progress);
        Assert.Equal("PaddleOCR", jobRu.StageLabel);
        Assert.Equal("PaddleOCR", jobEn.StageLabel);

        // Более ранний этап не откатывает достигнутый прогресс назад.
        ApplyBoth(new { status = "processing", message = "Проверка файла", result = new { stage = "validation" } });
        Assert.Equal(38, jobRu.Progress);

        ApplyBoth(new { status = "processing", message = "deepseek", result = new { stage = "deepseek" } });
        Assert.Equal(62, jobRu.Progress);
        Assert.Equal("DeepSeek-OCR-2", jobRu.StageLabel);
        Assert.Equal("DeepSeek-OCR-2", jobEn.StageLabel);

        ApplyBoth(new { status = "processing", message = "qwen", result = new { stage = "qwen" } });
        Assert.Equal(86, jobRu.Progress);
        Assert.Equal("Qwen", jobRu.StageLabel);
        Assert.Equal("Qwen", jobEn.StageLabel);

        // Следующая страница снова начинается с PaddleOCR: подпись текущая, прогресс не откатывается.
        ApplyBoth(new { status = "processing", message = "paddle", result = new { stage = "paddle" } });
        Assert.Equal("PaddleOCR", jobRu.StageLabel);
        Assert.Equal("PaddleOCR", jobEn.StageLabel);
        Assert.True(jobRu.Progress >= 86);
        Assert.True(jobEn.Progress >= 86);

        ApplyBoth(new
        {
            status = "server_processing",
            message = "В очереди",
            result = new { server_status = "queued", fallback = true, fallback_reason = "incomplete" }
        });
        Assert.Equal(92, jobRu.Progress);
        Assert.False(jobRu.Indeterminate);
        Assert.Equal("В очереди на сервере", jobRu.StageLabel);
        Assert.Equal("Queued on server", jobEn.StageLabel);
        Assert.False(jobRu.HasDetailNote);

        ApplyBoth(new
        {
            status = "server_processing",
            message = "Обработка",
            result = new { server_status = "running", publication_status = "unpublished" }
        });
        Assert.Equal(95, jobRu.Progress);
        Assert.Equal("Обрабатывается на сервере", jobRu.StageLabel);
        Assert.Equal("Processing on server", jobEn.StageLabel);
        Assert.Equal("База знаний: не опубликовано", jobRu.DetailNote);
        Assert.Equal("Knowledge base: not published", jobEn.DetailNote);

        ApplyBoth(new
        {
            status = "server_processing",
            message = "Обработка на сервере",
            result = new { server_status = "running", stage = "paddle", publication_status = "unpublished" }
        });
        Assert.Equal("PaddleOCR", jobRu.StageLabel);
        Assert.Equal("PaddleOCR", jobEn.StageLabel);

        ApplyBoth(new
        {
            status = "server_processing",
            message = "Обработка на сервере",
            result = new { server_status = "running", stage = "deepseek", publication_status = "unpublished" }
        });
        Assert.Equal("DeepSeek-OCR-2", jobRu.StageLabel);

        ApplyBoth(new
        {
            status = "server_processing",
            message = "Обработка на сервере",
            result = new { server_status = "running", stage = "qwen", publication_status = "unpublished" }
        });
        Assert.Equal("Qwen", jobRu.StageLabel);

        ApplyBoth(new
        {
            status = "completed",
            message = "Готово",
            result = new
            {
                processing_state = "RAW",
                fallback = true,
                fallback_reason = "resources",
                server_status = "completed",
                publication_status = "published",
                revision_id = revisionId.ToString()
            }
        });
        Assert.Equal(100, jobRu.Progress);
        Assert.False(jobRu.Indeterminate);
        Assert.Equal("Опубликовано в базе знаний", jobRu.StageLabel);
        Assert.Equal("Published to knowledge base", jobEn.StageLabel);
        Assert.False(jobRu.HasDetailNote);
        Assert.False(jobEn.HasDetailNote);
        Assert.True(jobRu.IsSuccess);
        Assert.Equal(revisionId, jobRu.Revision);
        Assert.True(jobRu.CanOpen);

        var reviewJob = new UploadJob("job-review", "processing", false);
        reviewJob.ApplyProgress(Event(new { status = "needs_review", result = new { revision_id = Guid.NewGuid() } }));
        Assert.True(LocalApi.IsUploadTerminal(reviewJob.Status));
        Assert.True(reviewJob.CanOpen);
        Assert.False(reviewJob.CanCancel);
        Assert.False(reviewJob.Indeterminate);
        Assert.Equal("Нужно подтверждение", reviewJob.StatusLabel);

        var failedJob = new UploadJob("job-err", "processing", false)
        {
            Source = new UploadSource("C:/docs/broken.pdf", null, "", "ru", "")
        };
        failedJob.ApplyProgress(Event(new { status = "error", message = "Соединение прервано" }));
        Assert.Equal(100, failedJob.Progress);
        Assert.False(failedJob.Indeterminate);
        Assert.True(failedJob.IsError);
        Assert.Equal("Ошибка обработки", failedJob.StageLabel);
        Assert.Equal("Соединение прервано", failedJob.DetailNote);
        Assert.True(failedJob.HasDetailNote);

        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var uploads = new UploadFormViewModel(false, api);
        uploads.Jobs.Add(jobRu);
        uploads.Jobs.Add(failedJob);
        uploads.Selected = jobRu;
        var view = new UploadFormView { DataContext = uploads };
        var window = new Window { Width = 960, Height = 700, Content = view, RequestedThemeVariant = ThemeVariant.Dark };
        try
        {
            window.Show();
            window.UpdateLayout();
            var queueView = view.GetVisualDescendants().OfType<UploadQueueView>().Single();
            var listBox = queueView.GetVisualDescendants().OfType<ListBox>().Single();
            Assert.True(double.IsPositiveInfinity(listBox.MaxHeight));
            Assert.Equal(Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled, ScrollViewer.GetVerticalScrollBarVisibility(listBox));

            var strips = queueView.GetVisualDescendants().OfType<SegmentStrip>().ToArray();
            Assert.Equal(2, strips.Length);
            Assert.Equal(100, strips[0].Level);
            Assert.DoesNotContain("failed", strips[0].Classes);
            Assert.Equal(100, strips[1].Level);
            Assert.Contains("failed", strips[1].Classes);

            Assert.True(window.TryFindResource("FailureBrush", ThemeVariant.Dark, out object? failObj));
            var failureColor = Assert.IsAssignableFrom<ISolidColorBrush>(failObj).Color;
            Assert.Equal(failureColor, Assert.IsAssignableFrom<ISolidColorBrush>(strips[1].Fill).Color);

            var texts = queueView.GetVisualDescendants().OfType<TextBlock>()
                .Where(block => block.IsVisible && !string.IsNullOrEmpty(block.Text))
                .Select(block => block.Text!)
                .ToArray();
            Assert.DoesNotContain(texts, text => text.Contains("→", StringComparison.Ordinal));
            Assert.DoesNotContain(texts, text => text.Contains("Передан на сервер (", StringComparison.Ordinal));
            Assert.Contains("Опубликовано в базе знаний", texts);
            Assert.Contains("Соединение прервано", texts);

            var item = listBox.GetVisualDescendants().OfType<ListBoxItem>().First();
            item.IsSelected = true;
            window.UpdateLayout();
            var presenter = item.GetVisualDescendants().OfType<Avalonia.Controls.Presenters.ContentPresenter>()
                .First(p => p.Name == "PART_ContentPresenter");
            Assert.Equal(Brushes.Transparent, presenter.Background);
        }
        finally { window.Close(); }
    });

    /// <summary>Сохраняет серверный порядок истории и не разворачивает список на клиенте.</summary>
    [Fact]
    public Task HistoryKeepsServerOrderWithoutReversing() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var first = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-000000000001");
        var second = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-000000000002");
        using var handler = new DelegateHandler(path =>
        {
            if (path.StartsWith("/api/local/documents/registry?"))
                return JsonSerializer.Serialize(new
                {
                    total = 2,
                    items = new[]
                    {
                        new { revision_id = first, filename = "newest.pdf", status = "completed", publication = "published", legal_status = "applicable" },
                        new { revision_id = second, filename = "older.pdf", status = "queued", publication = "unpublished", legal_status = "unknown" }
                    }
                });
            return """{"total":0,"items":[]}""";
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 705, Height = 800, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Registry);
            window.UpdateLayout();
            Assert.Equal(new[] { first, second }, catalog.Rows.Select(row => row.Revision!.Value).ToArray());
            Assert.Equal(new[] { "newest.pdf", "older.pdf" }, catalog.Rows.Select(row => row.Title).ToArray());
            var titles = catalogView.GetVisualDescendants().OfType<DocumentHistoryView>().Single()
                .GetVisualDescendants().OfType<TextBlock>()
                .Where(block => block.IsEffectivelyVisible && block.FontWeight == FontWeight.SemiBold && block.FontSize == 16)
                .Select(block => block.Text)
                .ToArray();
            Assert.Equal(new[] { "newest.pdf", "older.pdf" }, titles);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет, что полоса прокрутки не перекрывает карточки, кнопки и статусы.</summary>
    [Fact]
    public Task CatalogAndHistoryKeepScrollbarClearOfCardsButtonsAndStatuses() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DelegateHandler(path =>
        {
            if (path.StartsWith("/api/local/documents/registry?"))
                return JsonSerializer.Serialize(new
                {
                    total = 8,
                    items = Enumerable.Range(1, 8).Select(index => new
                    {
                        revision_id = Guid.Parse($"aaaaaaaa-bbbb-cccc-dddd-{index:D12}"),
                        filename = $"policy-{index}.pdf",
                        status = index == 1 ? "queued" : "completed",
                        publication = "unpublished",
                        legal_status = "unknown"
                    })
                });
            return JsonSerializer.Serialize(new
            {
                total = 8,
                items = Enumerable.Range(1, 8).Select(index => new
                {
                    revision_id = Guid.Parse($"bbbbbbbb-cccc-dddd-eeee-{index:D12}"),
                    document_id = $"doc-{index}",
                    filename = $"cat-{index}.pdf",
                    file_hash = $"hash-{index}",
                    created_at = "2026-12-01T00:00:00Z",
                    published_at = "2026-12-02T00:00:00Z",
                    publication = "published",
                    legal_status = "applicable"
                })
            });
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 705, Height = 420, Content = catalogView };
        try
        {
            window.Show();
            foreach (var mode in new[] { CatalogMode.Catalog, CatalogMode.Registry })
            {
                await catalog.LoadAsync(mode);
                window.UpdateLayout();

                var scroll = catalogView.GetVisualDescendants().OfType<ScrollViewer>()
                    .Single(viewer => viewer.IsVisible && viewer.Content is StackPanel);
                var content = Assert.IsType<StackPanel>(scroll.Content);
                var bar = VisibleVerticalScrollBar(scroll);
                double clearance = bar.Bounds.Width;
                Assert.True(content.Margin.Right >= clearance,
                    $"Нет правого отступа под полосу прокрутки: {content.Margin.Right:F1} < {clearance:F1}.");

                var historyView = catalogView.GetVisualDescendants().OfType<DocumentHistoryView>().Single();
                var listBox = historyView.GetVisualDescendants().OfType<ListBox>().Single();
                Assert.Equal(Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled,
                    ScrollViewer.GetVerticalScrollBarVisibility(listBox));

                void AssertClear(Control control, string kind)
                {
                    if (!control.IsEffectivelyVisible || control.Bounds.Width <= 0 || control.Bounds.Height <= 0) return;
                    Point right = control.TranslatePoint(new Point(control.Bounds.Width, 0), scroll)
                        ?? throw new InvalidOperationException($"{kind} position unavailable.");
                    Point barOrigin = bar.TranslatePoint(new Point(0, 0), scroll)
                        ?? throw new InvalidOperationException("Scrollbar position unavailable.");
                    Assert.True(right.X <= barOrigin.X + 0.5,
                        $"{kind} заходит в зону полосы прокрутки: right={right.X:F1}, bar={barOrigin.X:F1}.");
                }

                foreach (var card in historyView.GetVisualDescendants().OfType<Border>()
                    .Where(border => border.Classes.Contains("card")))
                    AssertClear(card, "Карточка");
                foreach (var button in content.GetVisualDescendants().OfType<Button>())
                    AssertClear(button, "Кнопка");
                foreach (var status in historyView.GetVisualDescendants().OfType<Border>()
                    .Where(border => !border.Classes.Contains("card")))
                    AssertClear(status, "Статус");
            }
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет перенос фильтров, кнопок истории и карточки редакции без обрезки и наложений.</summary>
    [Fact]
    public Task KnowledgeBaseLayoutAvoidsClippingFiltersButtonsAndRevisionScrollbars() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-000000000001");
        using var handler = new DelegateHandler(path =>
        {
            if (path.StartsWith("/api/local/documents/registry?"))
                return JsonSerializer.Serialize(new
                {
                    total = 8,
                    items = Enumerable.Range(1, 8).Select(index => new
                    {
                        revision_id = Guid.Parse($"aaaaaaaa-bbbb-cccc-dddd-{index:D12}"),
                        filename = $"policy-{index}.pdf",
                        status = "completed",
                        publication = "unpublished",
                        legal_status = "unknown"
                    })
                });
            if (path.Contains("/api/local/documents/registry/"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = revisionId,
                    filename = "policy-1.pdf",
                    publication = "published",
                    legal_status = "applicable",
                    truncated = true,
                    origins_total = 1,
                    origins = Array.Empty<object>(),
                    text = string.Join("\n", Enumerable.Range(1, 80).Select(i => $"Строка текста {i} для проверки внутренней полосы."))
                });
            return """{"total":0,"items":[]}""";
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 705, Height = 420, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Registry);
            catalog.Source = 2;
            catalog.Justified = 1;
            foreach (double width in new[] { 410d, 705d })
            {
                window.Width = width;
                catalogView.Width = width;
                window.UpdateLayout();

                var filters = catalogView.FindControl<WrapPanel>("RegistryFiltersPanel")!;
                foreach (var combo in filters.Children.OfType<ComboBox>())
                {
                    Assert.True(combo.Bounds.Width >= 150, $"Фильтр слишком узкий: {combo.Bounds.Width:F1}.");
                    var label = combo.GetVisualDescendants().OfType<TextBlock>()
                        .FirstOrDefault(block => block.IsEffectivelyVisible && !string.IsNullOrEmpty(block.Text));
                    if (label != null)
                        Assert.True(label.Bounds.Width + 1 >= Math.Min(label.DesiredSize.Width, combo.Bounds.Width - 36),
                            $"Текст фильтра обрезан: '{label.Text}'.");
                }
                foreach (var box in filters.Children.OfType<TextBox>())
                    Assert.True(box.Bounds.Width >= 150, $"Поле фильтра слишком узкое: {box.Bounds.Width:F1}.");

                AssertNoOverlapOrClip(catalogView, catalogView);
            }

            window.Width = 410;
            catalogView.Width = 410;
            window.Height = 360;
            await catalog.ShowRevisionAsync(revisionId);
            window.UpdateLayout();
            var details = catalogView.GetVisualDescendants().OfType<RevisionDetailsView>().Single();
            AssertNoOverlapOrClip(details, details);

            var inner = details.GetVisualDescendants().OfType<ScrollViewer>()
                .First(viewer => viewer.IsEffectivelyVisible && viewer.Content is StackPanel);
            var innerContent = Assert.IsType<StackPanel>(inner.Content);
            var innerBar = VisibleVerticalScrollBar(inner);
            Assert.True(innerContent.Margin.Right >= innerBar.Bounds.Width,
                $"Карточка редакции не оставляет место под полосу: {innerContent.Margin.Right:F1}.");
            Point innerBarX = innerBar.TranslatePoint(new Point(0, 0), inner)
                ?? throw new InvalidOperationException("Inner scrollbar position unavailable.");
            foreach (var expander in details.GetVisualDescendants().OfType<Expander>().Where(item => item.IsEffectivelyVisible))
            {
                expander.IsExpanded = true;
            }
            window.UpdateLayout();
            foreach (var expander in details.GetVisualDescendants().OfType<Expander>().Where(item => item.IsEffectivelyVisible))
            {
                Point right = expander.TranslatePoint(new Point(expander.Bounds.Width, 0), inner)
                    ?? throw new InvalidOperationException("Expander position unavailable.");
                Assert.True(right.X <= innerBarX.X + 0.5,
                    $"Секция карточки заходит под полосу: right={right.X:F1}, bar={innerBarX.X:F1}.");
            }

            foreach (var box in details.GetVisualDescendants().OfType<TextBox>()
                .Where(item => item.IsEffectivelyVisible && item.MaxHeight == 320))
            {
                var boxBar = box.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ScrollBar>()
                    .FirstOrDefault(item => item.IsEffectivelyVisible && item.Orientation == Orientation.Vertical && item.Bounds.Width > 0);
                if (boxBar is null) continue;
                var presenter = box.GetVisualDescendants().OfType<Avalonia.Controls.Presenters.TextPresenter>().First();
                Point presenterRight = presenter.TranslatePoint(new Point(presenter.Bounds.Width, 0), box)
                    ?? throw new InvalidOperationException("Text presenter position unavailable.");
                Point boxBarX = boxBar.TranslatePoint(new Point(0, 0), box)
                    ?? throw new InvalidOperationException("TextBox scrollbar position unavailable.");
                Assert.True(presenterRight.X <= boxBarX.X + 0.5,
                    $"Текст поля заходит под внутреннюю полосу: right={presenterRight.X:F1}, bar={boxBarX.X:F1}.");
            }
        }
        finally { window.Close(); }
    });

    /// <summary>Возвращает видимую вертикальную полосу прокрутки указанной области без вложенных полей.</summary>
    private static Avalonia.Controls.Primitives.ScrollBar VisibleVerticalScrollBar(ScrollViewer scroll) =>
        scroll.GetVisualDescendants().OfType<Avalonia.Controls.Primitives.ScrollBar>()
            .Single(bar => bar.IsEffectivelyVisible && bar.Orientation == Orientation.Vertical && bar.Bounds.Width > 0
                && bar.GetVisualAncestors().OfType<ScrollViewer>().FirstOrDefault() == scroll);

    /// <summary>Проверяет, что видимые кнопки не выходят за край и не перекрывают друг друга.</summary>
    private static void AssertNoOverlapOrClip(Control root, Control relative)
    {
        var buttons = root.GetVisualDescendants().OfType<Button>()
            .Where(button => button.IsEffectivelyVisible && button.Bounds.Width > 20)
            .Select(button =>
            {
                Point left = button.TranslatePoint(new Point(0, 0), relative)
                    ?? throw new InvalidOperationException("Button position unavailable.");
                Point right = button.TranslatePoint(new Point(button.Bounds.Width, 0), relative)
                    ?? throw new InvalidOperationException("Button edge unavailable.");
                return (Label: button.Content?.ToString(), Left: left.X, Right: right.X, Top: left.Y, Bottom: left.Y + button.Bounds.Height);
            }).ToArray();
        foreach (var button in buttons)
            Assert.True(button.Right <= relative.Bounds.Width + 0.5,
                $"Кнопка '{button.Label}' обрезана: right={button.Right:F1}, width={relative.Bounds.Width:F1}.");
        for (int i = 0; i < buttons.Length; i++)
        for (int j = i + 1; j < buttons.Length; j++)
        {
            var a = buttons[i];
            var b = buttons[j];
            bool overlap = a.Left < b.Right - 0.5 && b.Left < a.Right - 0.5 && a.Top < b.Bottom - 0.5 && b.Top < a.Bottom - 0.5;
            Assert.False(overlap, $"Кнопки '{a.Label}' и '{b.Label}' перекрываются.");
        }
    }

    /// <summary>Проверяет карточки редакций, детали редакции, скрытие пагинации, форматирование Origin и стиль Expander с анимацией.</summary>
    [Fact]
    public Task RegistryCardsAndRevisionDetailsLayoutFormattingAndExpanders() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
        var originUuid = Guid.Parse("99999999-8888-7777-6666-555555555555");
        var uploadUuid = Guid.Parse("77777777-6666-5555-4444-333333333333");
        int originsTotal = 1;
        using var handler = new DelegateHandler(path =>
        {
            if (path.StartsWith("/api/local/documents/registry?"))
                return JsonSerializer.Serialize(new
                {
                    total = 1,
                    items = new[]
                    {
                        new
                        {
                            revision_id = revisionId,
                            filename = "policy.pdf",
                            stage = "queued",
                            publication = "unpublished",
                            legal_status = "unknown"
                        }
                    }
                });
            if (path.StartsWith($"/api/local/documents/registry/{revisionId:D}"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = revisionId,
                    filename = "policy.pdf",
                    stage = "completed",
                    publication = "published",
                    legal_status = "applicable",
                    truncated = true,
                    origins_total = originsTotal,
                    origins = new object[]
                    {
                        new
                        {
                            source_type = "manual",
                            uploaded_at = "2026-12-12T10:05:00Z",
                            uploaded_by = "admin_user",
                            agent_name = "bank",
                            document_name_ru = "Регламент",
                            document_name_en = "Regulation",
                            manual_reason = "Плановое обновление",
                            manual_language = "ru",
                            operator_comment = "Проверено",
                            approved_by = "lead_user",
                            approved_at = "2026-12-12T11:00:00Z",
                            origin_id = originUuid.ToString(),
                            upload_id = uploadUuid.ToString()
                        },
                        new
                        {
                            source_type = "agent_request",
                            uploaded_at = "2026-12-12T12:00:00Z",
                            uploaded_by = "operator_user",
                            agent_name = "invest",
                            request_id = 42,
                            request_status = "approved"
                        }
                    },
                    text = "Текст документа"
                });
            if (path.StartsWith("/api/local/documents/history"))
                return """{"total":1,"items":[{"id":"h1","created_at":"2026-12-12T10:00:00Z","actor":"admin","action":"upload","agent_name":"bank"}]}""";
            return """{"total":1,"items":[{"revision_id":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","document_id":"doc-1","filename":"cat.pdf","file_hash":"abc123","created_at":"2026-12-01T00:00:00Z","published_at":"2026-12-02T00:00:00Z","publication":"published","legal_status":"applicable"}]}""";
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        using var catalogEn = new CatalogViewModel(true, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 1000, Height = 720, Content = catalogView, RequestedThemeVariant = ThemeVariant.Dark };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Registry);
            window.UpdateLayout();

            var entry = Assert.Single(catalog.Rows);
            Assert.False(entry.HasDescription);
            Assert.True(entry.HasDetails);
            Assert.Equal(2, entry.Details.Length);
            Assert.Equal("Публикация", entry.Details[0].Label);
            Assert.Equal("Не опубликовано", entry.Details[0].Value);
            Assert.Equal("Юридическое действие", entry.Details[1].Label);
            Assert.Equal("Не определено", entry.Details[1].Value);
            Assert.DoesNotContain(entry.Details, row => row.Label == "Обработка");

            var historyView = catalogView.GetVisualDescendants().OfType<DocumentHistoryView>().Single();
            var listBox = historyView.GetVisualDescendants().OfType<ListBox>().Single();
            Assert.Equal(Avalonia.Controls.Primitives.ScrollBarVisibility.Disabled, ScrollViewer.GetVerticalScrollBarVisibility(listBox));
            var listItem = listBox.GetVisualDescendants().OfType<ListBoxItem>().Single();
            listItem.IsSelected = true;
            window.UpdateLayout();
            var presenter = listItem.GetVisualDescendants().OfType<Avalonia.Controls.Presenters.ContentPresenter>()
                .First(p => p.Name == "PART_ContentPresenter");
            Assert.Equal(Brushes.Transparent, presenter.Background);

            await catalog.ShowRevisionAsync(revisionId);
            await catalogEn.ShowRevisionAsync(revisionId);
            window.UpdateLayout();

            Assert.Equal("policy.pdf", catalog.Filename);
            Assert.Equal(2, catalog.StatusRows.Length);
            Assert.True(catalog.StatusRows[0].Good);
            Assert.True(catalog.StatusRows[1].Good);
            Assert.DoesNotContain(catalog.StatusRows, row => row.Label == "Обработка");
            Assert.True(catalog.IsTruncated);
            Assert.False(catalog.HasOriginPagination);

            var detailsView = catalogView.GetVisualDescendants().OfType<RevisionDetailsView>().Single();
            var pagination = detailsView.FindControl<StackPanel>("OriginsPaginationPanel")!;
            Assert.False(pagination.IsVisible);
            Assert.DoesNotContain(detailsView.GetVisualDescendants().OfType<TextBlock>(),
                block => block.Text?.Contains("1–1 / 1") == true);

            string originRu = catalog.Fields[0].Value;
            Assert.Contains("Источник: Вручную", originRu);
            Assert.Contains("Дата: ", originRu);
            Assert.Contains("Загрузил: admin_user", originRu);
            Assert.Contains("Агент: Банк", originRu);
            Assert.Contains("Основание: Плановое обновление", originRu);
            Assert.Contains("Комментарий оператора: Проверено", originRu);
            Assert.Contains("Одобрил: lead_user", originRu);
            Assert.Contains("Дата одобрения: ", originRu);
            Assert.Contains("Источник: Заявка агента", originRu);
            Assert.Contains("№ заявки: #42 (Одобрено)", originRu);
            Assert.DoesNotContain(originUuid.ToString(), originRu);
            Assert.DoesNotContain(uploadUuid.ToString(), originRu);
            Assert.DoesNotContain("\nru\n", "\n" + originRu + "\n");
            Assert.DoesNotContain("\nen\n", "\n" + originRu + "\n");

            string originEn = catalogEn.Fields[0].Value;
            Assert.Contains("Source: Manual", originEn);
            Assert.Contains("Agent: Bank", originEn);
            Assert.Contains("Reason: Плановое обновление", originEn);
            Assert.Contains("Source: Agent request", originEn);
            Assert.Contains("Request ID: #42 (Approved)", originEn);
            Assert.DoesNotContain(originUuid.ToString(), originEn);

            var expanders = detailsView.GetVisualDescendants().OfType<Expander>().ToArray();
            Assert.NotEmpty(expanders);
            Assert.True(window.TryFindResource("ButtonSurface", ThemeVariant.Dark, out object? buttonSurfaceObj));
            var expectedSurface = Assert.IsAssignableFrom<ISolidColorBrush>(buttonSurfaceObj).Color;
            foreach (var expander in expanders)
            {
                Assert.Equal(expectedSurface, Assert.IsAssignableFrom<ISolidColorBrush>(expander.Background).Color);
                Assert.NotNull(expander.ContentTransition);
                expander.IsExpanded = !expander.IsExpanded;
                window.UpdateLayout();
            }
            var plainBox = detailsView.GetVisualDescendants().OfType<TextBox>().First();
            Assert.Contains("plain", plainBox.Classes);
            Assert.Equal(Brushes.Transparent, plainBox.Background);

            originsTotal = 25;
            await catalog.ShowRevisionAsync(revisionId);
            window.UpdateLayout();
            Assert.True(catalog.HasOriginPagination);
            Assert.True(pagination.IsVisible);

            await catalog.CloseDetailsAsync();
            await catalog.LoadAsync(CatalogMode.Catalog);
            Assert.True(Assert.Single(catalog.Rows).HasDescription);
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет отмену редакции, кнопки карточки, локализацию статусов и подтверждение спорных фрагментов.</summary>
    [Fact]
    public Task RegistryCancelAndRevisionReviewConfirmationFlow() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var queuedId = Guid.Parse("11111111-1111-1111-1111-111111111111");
        var reviewId = Guid.Parse("22222222-2222-2222-2222-222222222222");
        var reviewResultId = Guid.NewGuid();
        var oversizedId = Guid.NewGuid();
        var doneId = Guid.Parse("33333333-3333-3333-3333-333333333333");
        bool cancelled = false;
        bool confirmed = false;
        string? confirmBody = null;
        var postRoutes = new List<string>();

        using var handler = new RequestCaptureHandler((method, path, body) =>
        {
            if (method == HttpMethod.Post)
            {
                postRoutes.Add(path);
                if (path == $"/api/local/documents/registry/{queuedId:D}/cancel")
                {
                    cancelled = true;
                    return """{"status":"cancelled"}""";
                }
                if (path == $"/api/local/documents/registry/{reviewId:D}/confirm-review")
                {
                    confirmed = true;
                    confirmBody = body;
                    return """{"status":"queued"}""";
                }
            }
            if (path.StartsWith("/api/local/documents/registry?"))
                return JsonSerializer.Serialize(new
                {
                    total = 3,
                    items = new object[]
                    {
                        new { revision_id = queuedId, filename = "queued.pdf", status = cancelled ? "cancelled" : "queued", publication = "unpublished", legal_status = "unknown" },
                        new { revision_id = reviewId, filename = "review.pdf", status = confirmed ? "queued" : "needs_review", publication = "unpublished", legal_status = "unknown" },
                        new { revision_id = doneId, filename = "done.pdf", status = "completed", publication = "published", legal_status = "applicable" }
                    }
                });
            if (path.StartsWith($"/api/local/documents/registry/{oversizedId:D}"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = oversizedId, review_result_id = reviewResultId, filename = "large.pdf",
                    status = "needs_review", publication = "unpublished", legal_status = "unknown",
                    review_items = Enumerable.Repeat(new { reason = "ocr_gap" }, 5001)
                });
            if (path.StartsWith($"/api/local/documents/registry/{reviewId:D}"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = reviewId,
                    review_result_id = reviewResultId,
                    filename = "review.pdf",
                    status = confirmed ? "queued" : "needs_review",
                    publication = "unpublished",
                    legal_status = "unknown",
                    origins_total = 0,
                    origins = Array.Empty<object>(),
                    text = confirmed ? "Договор на 1000,00 руб." : "Договор на 100О руб.",
                    review_items = confirmed ? Array.Empty<object>() : new object[]
                    {
                        new
                        {
                            item_id = "rev-1",
                            preview_png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=",

                            block_id = "blk-1",
                            page_number = 2,
                            reason = "correction_uncertain",
                            recognized_text = "100О руб.",
                            suggested_text = "1000 руб.",
                            span_start = 10,
                            span_end = 19
                        },
                        new
                        {
                            item_id = "rev-2",
                            block_id = "blk-2",
                            page_number = (int?)null,
                            reason = "ocr_uncertain",
                            recognized_text = "Догов0р",
                            suggested_text = "Договор",
                            span_start = 0,
                            span_end = 7
                        },
                        new
                        {
                            item_id = "rev-3", block_id = "blk-3", page_number = 1,
                            reason = "ocr_gap", recognized_text = "[Нераспознанная область]",
                            suggested_text = "", span_start = 0, span_end = 23, preview_png = "bad!"
                        }
                    }
                });
            return """{"total":0,"items":[]}""";
        });

        var ruText = new DocumentText(false);
        var enText = new DocumentText(true);
        Assert.Equal("Нужно подтверждение", ruText.DocumentStatus("needs_review"));
        Assert.Equal("Needs review", enText.DocumentStatus("needs_review"));
        Assert.Equal("Отменено", ruText.DocumentStatus("cancelled"));
        Assert.Equal("Cancelled", enText.DocumentStatus("cancelled"));

        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 1000, Height = 760, Content = catalogView };
        try
        {
            window.Show();
            await catalog.LoadAsync(CatalogMode.Registry);
            window.UpdateLayout();

            Assert.Equal(3, catalog.Rows.Length);
            Assert.True(catalog.Rows[0].CanCancel);
            Assert.True(catalog.Rows[1].CanCancel);
            Assert.Equal("Нужно подтверждение", catalog.Rows[1].Status);
            Assert.False(catalog.Rows[2].CanCancel);
            Assert.False(catalog.Rows[0].HasCancelledStatus);
            Assert.False(catalog.Rows[1].HasCancelledStatus);
            Assert.False(catalog.Rows[2].HasCancelledStatus);

            var historyView = catalogView.GetVisualDescendants().OfType<DocumentHistoryView>().Single();
            var buttons = historyView.GetVisualDescendants().OfType<Button>().ToArray();
            Assert.Equal("Отменить", catalog.Rows[0].CancelLabel);
            var detailsButtons = buttons.Where(b => Equals(b.Content, "Детали ревизии")).ToArray();
            Assert.Equal(3, detailsButtons.Length);
            Assert.All(detailsButtons, b =>
            {
                Assert.Contains("accent", b.Classes);
                Assert.Equal(HorizontalAlignment.Right, b.HorizontalAlignment);
            });

            await catalog.CancelRevisionAsync(queuedId);
            Assert.Contains($"/api/local/documents/registry/{queuedId:D}/cancel", postRoutes);
            Assert.Equal("Отменено", catalog.Rows[0].Status);
            Assert.False(catalog.Rows[0].CanCancel);
            Assert.True(catalog.Rows[0].HasCancelledStatus);
            Assert.True(catalog.Rows[1].CanCancel);
            Assert.False(catalog.Rows[1].HasCancelledStatus);
            window.UpdateLayout();
            historyView = catalogView.GetVisualDescendants().OfType<DocumentHistoryView>().Single();
            var cancelledCard = historyView.GetVisualDescendants().OfType<Border>()
                .Single(border => border.Classes.Contains("card") && ReferenceEquals(border.DataContext, catalog.Rows[0]));
            Assert.DoesNotContain(cancelledCard.GetVisualDescendants().OfType<Button>(),
                button => button.IsVisible && Equals(button.Content, "Отменить"));
            Assert.True(window.TryFindResource("FailureBrush", window.ActualThemeVariant, out object? failObj));
            var failureColor = Assert.IsAssignableFrom<ISolidColorBrush>(failObj).Color;
            var cancelledLabels = cancelledCard.GetVisualDescendants().OfType<TextBlock>()
                .Where(block => block.IsVisible && block.Text == "Отменено")
                .ToArray();
            Assert.Equal(2, cancelledLabels.Length);
            Assert.All(cancelledLabels, block =>
                Assert.Equal(failureColor, Assert.IsAssignableFrom<ISolidColorBrush>(block.Foreground).Color));
            var cancelledStatus = cancelledLabels.Single(block => block.HorizontalAlignment == HorizontalAlignment.Left);
            Assert.Equal(HorizontalAlignment.Left, cancelledStatus.HorizontalAlignment);

            await catalog.ShowRevisionAsync(oversizedId);
            Assert.False(catalog.HasReviewItems);
            Assert.True(catalog.Fields[0].Expanded);
            Assert.Equal(ruText.ReviewLimit(5001, 5000), catalog.Fields[0].Value);
            await catalog.ConfirmReviewAsync();
            Assert.DoesNotContain(postRoutes, route => route.EndsWith("/confirm-review"));
            await catalog.ShowRevisionAsync(reviewId);
            window.UpdateLayout();
            Assert.True(catalog.HasReviewItems);
            Assert.True(catalog.HasReviewGaps);
            Assert.Equal(3, catalog.ReviewItems.Length);
            Assert.NotNull(catalog.ReviewItems[0].Preview);
            Assert.Null(catalog.ReviewItems[2].Preview);
            Assert.True(catalog.ReviewItems[2].IsGap);
            Assert.Equal("", catalog.ReviewItems[2].EditedText);
            var recognized = catalog.Fields.Single(field => field.Name == ruText.Text);
            Assert.Equal("Договор на 100О руб.", recognized.Value);
            Assert.True(recognized.Expanded);
            Assert.DoesNotContain(catalog.Fields, field => field.Name == "Покрытие текста по страницам");
            Assert.DoesNotContain(catalog.Fields, field => field.Name == "Качество");
            Assert.Equal("Стр. 2", catalog.ReviewItems[0].PageLabel);
            Assert.Equal("Спорная коррекция", catalog.ReviewItems[0].ReasonLabel);
            Assert.Equal("1000 руб.", catalog.ReviewItems[0].EditedText);
            Assert.Equal("", catalog.ReviewItems[1].PageLabel);
            Assert.Equal("Неуверенный OCR", catalog.ReviewItems[1].ReasonLabel);

            var detailsView = catalogView.GetVisualDescendants().OfType<RevisionDetailsView>().Single();
            var reviewExpander = detailsView.FindControl<Expander>("ReviewExpander")!;
            Assert.True(reviewExpander.IsVisible);
            Assert.True(reviewExpander.IsExpanded);

            catalog.ReviewItems[0].EditedText = "1000,00 руб.";
            await catalog.ConfirmReviewAsync();
            Assert.Contains($"/api/local/documents/registry/{reviewId:D}/confirm-review", postRoutes);
            Assert.NotNull(confirmBody);
            using var doc = JsonDocument.Parse(confirmBody!);
            Assert.Equal(reviewResultId, doc.RootElement.GetProperty("review_result_id").GetGuid());
            var sentItems = doc.RootElement.GetProperty("items");
            Assert.Equal(3, sentItems.GetArrayLength());
            Assert.Equal("", sentItems[2].GetProperty("text").GetString());
            Assert.Equal("blk-1", sentItems[0].GetProperty("block_id").GetString());
            Assert.Equal(10, sentItems[0].GetProperty("span_start").GetInt32());
            Assert.Equal(19, sentItems[0].GetProperty("span_end").GetInt32());
            Assert.Equal("1000,00 руб.", sentItems[0].GetProperty("text").GetString());
            Assert.False(catalog.HasReviewItems);
            Assert.Equal(ruText.DocumentStatus("queued"), catalog.Rows[1].Status);
            Assert.Equal("Договор на 1000,00 руб.", catalog.Fields.Single(field => field.Name == ruText.Text).Value);
        }
        finally { window.Close(); }
    });

    /// <summary>Показывает итоговый текст карточки и не падает без прежних полей структуры и качества.</summary>
    [Fact]
    public Task RevisionCardShowsRecognizedTextWithoutLegacyFields() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        var revisionId = Guid.Parse("aaaaaaaa-bbbb-cccc-dddd-000000000099");
        using var handler = new DelegateHandler(path =>
        {
            if (path.Contains("/api/local/documents/registry/"))
                return JsonSerializer.Serialize(new
                {
                    revision_id = revisionId,
                    filename = "scan.pdf",
                    publication = "published",
                    legal_status = "applicable",
                    origins_total = 0,
                    origins = Array.Empty<object>(),
                    text = "Итоговый текст после Qwen",
                    requisites = new[] { "Договор № 12" },
                    categories = new[] { "bank" },
                    relations = Array.Empty<object>()
                });
            return """{"total":0,"items":[]}""";
        });
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var catalog = new CatalogViewModel(false, api);
        var catalogView = new CatalogView { DataContext = catalog };
        var window = new Window { Width = 900, Height = 640, Content = catalogView };
        try
        {
            window.Show();
            await catalog.ShowRevisionAsync(revisionId);
            window.UpdateLayout();

            Assert.True(catalog.ShowingDetails);
            var text = Assert.Single(catalog.Fields, field => field.Name == catalog.Text.Text);
            Assert.Equal("Итоговый текст после Qwen", text.Value);
            Assert.True(text.Expanded);
            Assert.True(catalog.Fields[0].Expanded);
            Assert.Equal(catalog.Text.Origins, catalog.Fields[0].Name);
            Assert.Contains(catalog.Fields, field => field.Name == catalog.Text.References);
            Assert.Contains(catalog.Fields, field => field.Name == catalog.Text.Categories);
            Assert.Contains(catalog.Fields, field => field.Name == catalog.Text.Relations);
            Assert.DoesNotContain(catalog.Fields, field => field.Name is "Структура" or "Качество" or "Покрытие текста по страницам");

            var details = catalogView.GetVisualDescendants().OfType<RevisionDetailsView>().Single();
            var expanders = details.GetVisualDescendants().OfType<Expander>().Where(item => item.IsEffectivelyVisible).ToArray();
            var textExpander = Assert.Single(expanders, item => Equals(item.Header, catalog.Text.Text));
            Assert.True(textExpander.IsExpanded);
            Assert.Contains(details.GetVisualDescendants().OfType<TextBox>(),
                box => box.IsEffectivelyVisible && box.Text == "Итоговый текст после Qwen");
        }
        finally { window.Close(); }
    });

    /// <summary>Проверяет, что ручная загрузка отправляет source_type без поля agent_name.</summary>
    [Fact]
    public Task ManualUploadSubmitsSourceTypeWithoutAgentName() => AvaloniaHeadlessFixture.RunAsync(async () =>
    {
        using var handler = new DocumentsHandler();
        using var api = new LocalApi(12456, "test-secret", () => true, handler);
        using var uploads = new UploadFormViewModel(false, api);
        string file = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(file, "manual upload payload");
            uploads.Select([file]);
            uploads.Reason = "Обновление регламента";
            await uploads.SendAsync();

            var form = Assert.Single(handler.Uploads);
            Assert.False(form.ContainsKey("agent_name"));
            Assert.Equal("manual", form["source_type"]);
            Assert.Equal("Обновление регламента", form["reason"]);
            var job = Assert.Single(uploads.Jobs);
            Assert.Equal(Path.GetFileName(file), job.Title);

            var blankAgent = new UploadSource(file, "   ", "", "ru", "");
            await blankAgent.SubmitAsync(api, CancellationToken.None);
            Assert.Equal(2, handler.Uploads.Count);
            Assert.False(handler.Uploads[1].ContainsKey("agent_name"));
            Assert.Equal("manual", handler.Uploads[1]["source_type"]);
        }
        finally
        {
            File.Delete(file);
        }
    });

    /// <summary>Нажимает видимую кнопку с заданной подписью.</summary>
    private static void ClickVisible(Control owner, string label) =>
        owner.GetVisualDescendants().OfType<Button>()
            .Single(button => button.IsEffectivelyVisible && button.Content?.ToString() == label)
            .RaiseEvent(new RoutedEventArgs(Button.ClickEvent));

    /// <summary>Ждёт условие интерфейса с ограничением времени.</summary>
    private static async Task WaitUntil(Func<bool> ready, string timeoutMessage)
    {
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        while (!ready())
        {
            if (stopwatch.ElapsedMilliseconds > 10_000) throw new TimeoutException(timeoutMessage);
            await Task.Delay(5);
        }
    }

    /// <summary>Возвращает фиксированный JSON по пути локального API.</summary>
    private sealed class DelegateHandler(Func<string, string> responder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responder(request.RequestUri!.PathAndQuery))
            });
    }

    /// <summary>Перехватывает метод, путь и тело запроса к локальному API.</summary>
    private sealed class RequestCaptureHandler(Func<HttpMethod, string, string?, string> responder) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string? body = request.Content != null ? await request.Content.ReadAsStringAsync(token) : null;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responder(request.Method, request.RequestUri!.PathAndQuery, body))
            };
        }
    }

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

    private sealed class ErrorCodeRequestsHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            string route = request.RequestUri!.AbsolutePath;
            string body = route switch
            {
                "/api/local/agent-requests" => """[{"id":15,"status":"pending","agent_name":"bank","document_name_ru":"Документ"}]""",
                "/api/local/agent-requests/reject" => """{"status":"error","results":[{"request_id":15,"status":"rejected","error_code":"already_processed"}]}""",
                _ => """{}"""
            };
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) });
        }
    }

    [Fact]
    /// <summary>Отображает статус уже обработанной заявки при получении error_code=already_processed.</summary>
    public async Task RequestsViewModelRecognizesErrorCodeAlreadyProcessed()
    {
        using var api = new LocalApi(12456, "test-secret", () => true, new ErrorCodeRequestsHandler());
        using var requests = new RequestsViewModel(false, api);
        await requests.RefreshAsync();
        requests.Rows[0].Chosen = true;
        await requests.DecideAsync(false);
        Assert.Contains(requests.Text.AlreadyProcessed, requests.Outcome);
        Assert.DoesNotContain(requests.Text.Failed, requests.Outcome);
    }

    /// <summary>Имитирует локальный API каталога, заявок, загрузки и журнала аудита.</summary>
    private sealed class DocumentsHandler : HttpMessageHandler
    {
        internal string Path = "", Query = "";
        internal bool Partial { get; set; }
        internal readonly Guid Revision = Guid.Parse("12345678-1234-1234-1234-123456789abc");
        internal readonly List<Dictionary<string, string>> Uploads = [];
        internal bool RefuseVerification;
        internal bool RefuseAuditLogs;
        internal bool UnauthorizedAuditLogs;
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
            if (route.EndsWith("/audit/logs") && UnauthorizedAuditLogs) return new(HttpStatusCode.Unauthorized);
            if (route.EndsWith("/audit/logs") && RefuseAuditLogs) return new(HttpStatusCode.InternalServerError);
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
