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
                effective_model = "qwen3-4b", message = "", limits = new { local = count, transfer = count },
                cores = 8, threads = 16, cpu = "CPU", sample_seconds = .019, ram_total = 16L << 30,
                ram_available = (location == "server" ? 3L : 8L) << 30, disk_free = 25L << 30, disk_total = 100L << 30,
                models = new[] { "qwen3-8b", "qwen3-1.7b", "qwen3-4b" }.Select(id => new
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
            Assert.Equal(new[] { "qwen3-1.7b", "qwen3-4b", "qwen3-8b" }, station.Names);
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
    [InlineData("qwen3-1.7b", "Qwen3 1.7B Q4_K_M", "Qwen 3 1.7B")]
    [InlineData("qwen3-4b", "Qwen3 4B Q4_K_M", "Qwen 3 4B")]
    [InlineData("qwen2.5-7b", "Qwen2.5 7B Q4_K_M", "Qwen 2.5 7B")]
    [InlineData("qwen3-8b", "Qwen3 8B Q4_K_M", "Qwen 3 8B")]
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
            Assert.Equal("Модель коррекции (Qwen 3 4B)", label.Text);

            ru.Index = 0;
            window.UpdateLayout();
            Assert.Equal("Модель коррекции (Qwen 3 1.7B)", label.Text);

            ru.Index = 2;
            window.UpdateLayout();
            Assert.Equal("Модель коррекции (Qwen 3 8B)", label.Text);

            Assert.Equal("Correction model (Qwen 3 4B)", en.ModelLabel);
            en.Index = 0;
            Assert.Equal("Correction model (Qwen 3 1.7B)", en.ModelLabel);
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
            await Task.Delay(70);
            window.UpdateLayout();
            Assert.Equal("Ошибка согласования", warning.Text);
            Assert.Equal(1, approvalNotice.Opacity, 2);
            Assert.True(approvalNotice.IsHitTestVisible);
            Assert.Equal(dialogBeforeY, approvalContent.TranslatePoint(new Point(0, 0), window)!.Value.Y, 1);

            await Task.Delay(220);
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
