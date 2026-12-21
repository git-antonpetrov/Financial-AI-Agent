using System.IO;
using System.Net;
using System.Net.Http;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Threading;
using FinancialAdmin;

/// <summary>Проверяет рабочее окно WPF без сетевых запросов и системного хранилища сертификатов.</summary>
internal static partial class Program
{
    /// <summary>Создаёт скрытое окно и запускает проверки на UI-потоке Windows.</summary>
    [STAThread]
    private static int Main(string[] args)
    {
        if (args is ["--backend"])
        {
            CheckBackendAsync().GetAwaiter().GetResult();
            return 0;
        }
        TestSubscriptionAsync().GetAwaiter().GetResult();
        var start = System.Diagnostics.Stopwatch.StartNew();
        var app = CreateApplication();
        app.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(app.Dispatcher));
        using var stub = new ApiStub();
        using var api = new LocalApi(54321, "isolated-test", () => true, stub);
        var window = new MainWindow(api)
        {
            ShowActivated = false, ShowInTaskbar = false,
            WindowStartupLocation = WindowStartupLocation.Manual,
            Left = -20000, Top = -20000, Width = 1220, Height = 790
        };
        window.Show();
        try
        {
            if (args is ["--baseline", var language, var output])
                return RunBaseline(window, stub, language, output, start);
            TestScreens(window, stub, args.FirstOrDefault());
            TestTransport(api);
            window.Close();
            TestRestart(stub);
            TestSidecarUnavailable(stub);
            if (stub.InvalidRequest) throw new InvalidOperationException("Unexpected IPC request");
            Console.WriteLine("WPF and IPC checks passed.");
            return 0;
        }
        finally { if (window.IsLoaded) window.Close(); }
    }

    /// <summary>Проверяет сброс доступности LocalApi и обновление индикатора окна при падении sidecar.</summary>
    private static void TestSidecarUnavailable(ApiStub stub)
    {
        bool sidecarRunning = true;
        using var api = new LocalApi(54321, "isolated-test", () => sidecarRunning, stub);
        var window = new MainWindow(api) { ShowActivated = false, ShowInTaskbar = false, Left = -20000 };
        window.Show();
        try
        {
            Pump(window);
            Descendants(window).OfType<PasswordBox>().Single().Password = "example";
            Click(window, "Подключиться");
            Expect(window, "●  Подключено");
            sidecarRunning = false;
            try
            {
                api.GetAsync(LocalApi.HealthRoute).GetAwaiter().GetResult();
                throw new InvalidOperationException("Expected HttpRequestException when sidecar is stopped");
            }
            catch (HttpRequestException) { }
            if (api.Reachable) throw new InvalidOperationException("LocalApi.Reachable remained true after sidecar stop");
            Pump(window);
            Expect(window, "●  Локальный сервис недоступен");
        }
        finally
        {
            sidecarRunning = true;
            window.Close();
        }
    }

    /// <summary>Проверяет независимость настроек в новом окне с тем же состоянием IPC.</summary>
    private static void TestRestart(ApiStub stub)
    {
        using var api = new LocalApi(54321, "isolated-test", () => true, stub);
        var window = new MainWindow(api) { ShowActivated = false, ShowInTaskbar = false, Left = -20000 };
        window.Show();
        try
        {
            Pump(window);
            Descendants(window).OfType<PasswordBox>().Single().Password = "example";
            Click(window, "Подключиться");
            Click(window, "Настройки");
            string Limit(string name) => Descendants(window).OfType<TextBox>()
                .Single(b => AutomationProperties.GetName(b) == name).Text;
            if (Limit("Одновременно на этом компьютере") != "1" || Limit("Одновременно на сервере") != "4" || Limit("Одновременные передачи на сервер") != "5"
                || Descendants(window).OfType<RadioButton>().Single(b => b.Content as string == "На сервере").IsChecked != true)
                throw new InvalidOperationException("Settings not restored on startup");
            var directory = Directory.CreateTempSubdirectory();
            var path = Path.Combine(directory.FullName, "Договор.pdf");
            try
            {
                File.WriteAllText(path, "sample");
                int initial = stub.UploadCount;
                stub.Complete = new();
                window.QueueFiles(Enumerable.Repeat((path, "bank"), 4));
                Pump(window);
                if (stub.UploadCount != initial + 4) throw new InvalidOperationException("Missing server uploads");
                Click(window, "Выйти");
                stub.Complete.SetResult();
                Pump(window);
                if (stub.UploadCount != initial + 4 || stub.Cancelled != 4)
                    throw new InvalidOperationException("Sign-out did not cancel the queue");
            }
            finally
            {
                File.Delete(path);
                directory.Delete();
            }
        }
        finally { window.Close(); }
    }

    /// <summary>Имитирует ввод и переходы теми же кнопками, которые видит пользователь.</summary>
    private static void TestScreens(MainWindow window, ApiStub stub, string? output)
    {
        Pump(window);
        TestWorkstation(window, stub);
        TestEnrollmentFailures(window, stub);
        Capture(window, output, "login");
        if (Descendants(window).OfType<TextBox>().Any(field => field.IsVisible && field.Text.Length > 0))
            throw new InvalidOperationException("Unexpected sign-in defaults");
        Click(window, "EN");
        Click(window, "RU");
        var password = Descendants(window).OfType<PasswordBox>().Single();
        password.Password = "example";
        Click(window, "Подключиться");
        if (!stub.LoggedIn) throw new InvalidOperationException("Login failed");
        Click(window, "Настройки");
        if (Descendants(window).OfType<RadioButton>().Single(b => b.Content as string == "На этом компьютере").IsChecked != true
            || Descendants(window).OfType<TextBox>().Single(b => AutomationProperties.GetName(b) == "Одновременно на этом компьютере").Text != "2"
            || Descendants(window).OfType<ComboBox>().Single().SelectedIndex != 2)
            throw new InvalidOperationException("Lost workstation settings");
        TextBox ServerLimit() => Descendants(window).OfType<TextBox>()
            .Single(b => AutomationProperties.GetName(b) == "Одновременно на сервере");
        if (ServerLimit().Text != "1") throw new InvalidOperationException("Invalid server default");
        ServerLimit().Text = "2.5";
        Click(window, "Сохранить на сервере");
        Expect(window, "Укажи число файлов от 1 до 32.");
        ServerLimit().Text = "4";
        Click(window, "Сохранить на сервере");
        Click(window, "Домой");
        Click(window, "Настройки");
        if (ServerLimit().Text != "4") throw new InvalidOperationException("Lost server setting");
        stub.DenyLimitWrite = true;
        ServerLimit().Text = "2";
        Click(window, "Сохранить на сервере");
        Expect(window, "Недостаточно прав");
        Click(window, "Перечитать");
        if (ServerLimit().Text != "4" || ServerLimit().IsEnabled)
            throw new InvalidOperationException("Denied write changed server limit or retained write permission");
        stub.DenyLimitWrite = false;
        Click(window, "Домой");
        Expect(window, "Активные диалоги");
        foreach (string name in new[] { "RAG", "Bank", "Invest", "Digital", "Analytics" })
            Expect(window, name);
        Expect(window, "●  Подключено");
        TestHealthLegend(window);
        Capture(window, output, "home");
        TestMonitoring(window, stub, output);
        Click(window, "Домой");
        stub.Disconnected = true;
        Click(window, "Обновить");
        Expect(window, "●  Нет подключения");
        stub.Disconnected = false;
        Click(window, "Обновить");
        Expect(window, "●  Подключено");
        Click(window, "Свернуть меню");
        Click(window, "Загрузка в RAG");
        if (Descendants(window).OfType<Button>().Any(b => AutomationProperties.GetName(b) == "Пояснение к индикаторам"))
            throw new InvalidOperationException("Compact sidebar kept the info icon");
        Capture(window, output, "compact");
        Click(window, "Развернуть меню");
        Click(window, "Назад");
        Expect(window, "Активные диалоги");
        Click(window, "Загрузка в RAG");
        Click(window, "Банк");
        Expect(window, "Группа действует только в локальной очереди и не влияет на выбор коллекции RAG. Основание загрузки сохраняется в серверном реестре вместе с редакцией.");
        Capture(window, output, "documents");
        TestQueue(window, stub, output);
        TestManualUploadOrigin(window, stub);
        Click(window, "Заявки RAG");
        TestRequestCountAlignment(window, "Выбрано 0");
        Capture(window, output, "requests");
        var original = window.Width;
        window.Width = window.MinWidth;
        stub.LongRequest = true;
        Click(window, "Обновить");
        var check = Descendants(window).OfType<CheckBox>().Single();
        check.IsChecked = true;
        check.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Pump(window);
        TestRequestCountAlignment(window, "Выбрано 1");
        Capture(window, output, "narrow");
        window.Width = original;
        stub.LongRequest = false;
        TestAgentRequestsOriginsAndPartial(window, stub);
        Click(window, "Журнал аудита");
        Expect(window, "Цепочка хешей подтверждена");
        Expect(window, "admin   ·   LOGIN");
        Capture(window, output, "audit");
        Click(window, "Finance AI");
        Expect(window, "Активные диалоги");
        Click(window, "Назад");
        Click(window, "Домой");
        Expect(window, "Активные диалоги");
        Click(window, "Выйти");
        Expect(window, "Вход администратора");
        if (stub.LoggedIn || Descendants(window).OfType<PasswordBox>().Single().Password.Length != 0)
            throw new InvalidOperationException("Session data retained after sign-out");
    }

    /// <summary>Проверяет первый запуск, ручной выбор, валидацию и повторное открытие настроек.</summary>
    private static void TestWorkstation(MainWindow window, ApiStub stub)
    {
        RadioButton Option(string label) => Descendants(window).OfType<RadioButton>()
            .Single(b => b.Content as string == label);
        TextBox Limit() => Descendants(window).OfType<TextBox>()
            .Single(b => AutomationProperties.GetName(b) == "Одновременно на этом компьютере");
        ComboBox Models() => Descendants(window).OfType<ComboBox>().Single();

        Expect(window, "Рекомендуется — На сервере");
        if (Option("На сервере").IsChecked != true || Limit().Text != "1" || Models().Items.Count != 4)
            throw new InvalidOperationException("Invalid workstation defaults");
        Option("На этом компьютере").IsChecked = true;
        Models().SelectedIndex = 2;
        Limit().Text = "0";
        Click(window, "Сохранить выбор");
        Expect(window, "Укажи число файлов от 1 до 32.");
        if (stub.Configured) throw new InvalidOperationException("Saved invalid limit");
        Limit().Text = "2";
        if (!Descendants(window).OfType<TextBlock>().Any(t => t.IsVisible
            && t.Text.Contains("Hugging Face") && t.Text.Contains("SHA-256")))
            throw new InvalidOperationException("Missing model source and verification notice");
        Click(window, "Установить");
        void WaitFor(Func<bool> ready)
        {
            var timeout = System.Diagnostics.Stopwatch.StartNew();
            while (!ready())
            {
                if (timeout.Elapsed > TimeSpan.FromSeconds(5))
                    throw new InvalidOperationException("Model installation did not advance");
                Pump(window);
                Thread.Sleep(10);
            }
        }
        WaitFor(() => Descendants(window).OfType<TextBlock>().Any(t => t.IsVisible
            && t.Text == $"qwen2.5-7b · qwen.gguf · {1d:N1} / {2d:N1} МиБ"));
        Click(window, "Отменить");
        WaitFor(() => Descendants(window).OfType<TextBlock>().Any(t => t.IsVisible
            && t.Text == "Установка модели отменена."));
        if (stub.Installed) throw new InvalidOperationException("Cancelled installation marked installed");
        Click(window, "Установить");
        WaitFor(() => Descendants(window).OfType<TextBlock>().Any(t => t.IsVisible
            && t.Text == $"qwen2.5-7b · qwen.gguf · {1d:N1} / {2d:N1} МиБ"));
        stub.Download.SetResult();
        WaitFor(() => Descendants(window).OfType<Button>().Any(b => b.IsEnabled && b.Content as string == "Проверить пакет"));
        if (!stub.Installed) throw new InvalidOperationException("Package selection not submitted");
        Click(window, "Проверить пакет");
        Click(window, "Сохранить выбор");
        if (!stub.Configured) throw new InvalidOperationException("Missing preferences");
        Expect(window, "Вход администратора");
    }

    /// <summary>Проверяет отображение снимка, отказов API, фильтров и истории RAG.</summary>
    private static void TestMonitoring(MainWindow window, ApiStub stub, string? output)
    {
        Expect(window, "Запущено контейнеров   2 / 3");
        Expect(window, "Соединений TCP вне схемы   2");
        Expect(window, "Сбои   0");
        Expect(window, "Замечания проверок   3");
        Click(window, "Ресурсы");
        Expect(window, "Сетевой трафик");
        Expect(window, "6 GiB / 8 GiB");
        Capture(window, output, "resources");
        var original = window.Width;
        window.Width = window.MinWidth;
        Click(window, "Контейнеры");
        Expect(window, "exited (0)");
        Expect(window, "running  ·  healthy");
        var containerStatus = Descendants(window).OfType<TextBlock>().First(block => block.Text == "running  ·  healthy");
        if (!HasOuterScroll(containerStatus))
            throw new InvalidOperationException("The container list lost page scrolling");
        Capture(window, output, "containers");
        Click(window, "Сети и связи");
        Expect(window, "172.18.0.0/16");
        Expect(window, "gateway-1");
        if (!HasArrow()) throw new InvalidOperationException("Observed connection missing");

        bool HasArrow() => Descendants(window).OfType<System.Windows.Shapes.Path>()
            .Any(x => AutomationProperties.GetName(x) == "agent-runtime → gateway-1");
        Capture(window, output, "network");
        foreach (var (state, message) in new[]
        {
            ("partial", "Получены неполные данные TCP"),
            ("empty", "В этом замере внутренних связей не обнаружено"),
            ("unknown", "Наблюдение TCP недоступно"),
            ("legacy", "Нет данных мониторинга (HTTP 502)"),
            ("stopped", "Нет данных мониторинга (HTTP 502)")
        })
        {
            stub.ReportState = state;
            Click(window, "Обновить");
            Expect(window, message);
            if (state != "partial" && HasArrow())
                throw new InvalidOperationException("Unobserved connection retained");
        }
        stub.ReportState = "topology";
        Click(window, "Обновить");
        TestTopology(window, output, original);
        stub.ReportState = "topology";
        stub.HideIngressFromCatalog = true;
        Click(window, "Обновить");
        if (Descendants(window).OfType<System.Windows.Shapes.Path>()
            .Any(path => AutomationProperties.GetName(path) == "outside → caddy-app"))
            throw new InvalidOperationException("The desktop retained a catalog route removed by the server");
        stub.HideIngressFromCatalog = false;
        stub.ReportState = "new-network";
        Click(window, "Обновить");
        Expect(window, "Справочник недоступен");
        Expect(window, "user_services_net");
        Expect(window, "user-api");
        Expect(window, "user-db");
        if (!Descendants(window).OfType<System.Windows.Shapes.Path>()
            .Any(path => AutomationProperties.GetName(path) == "user-api → user-db" && path.StrokeDashArray.Count == 0))
            throw new InvalidOperationException("An observed route in a newly added subnet is missing");
        stub.ReportState = "ok";
        Click(window, "Логи контейнеров");
        Expect(window, "startup");
        Descendants(window).OfType<Expander>().Single().IsExpanded = true;
        Pump(window);
        Expect(window, "Runtime started");
        Capture(window, output, "logs");
        Click(window, "error");
        Expect(window, "Нет записей");
        Click(window, "Анклав");
        Expect(window, "Gramine Direct");
        Expect(window, "test-channel");
        Capture(window, output, "enclave");
        stub.ReportState = "stale";
        Click(window, "Обновить");
        if (!Descendants(window).OfType<TextBlock>().Any(x => x.Text.StartsWith("Данные устарели")))
            throw new InvalidOperationException("Stale snapshot presented as current");
        if (Descendants(window).OfType<TextBlock>().Any(x => x.Text == "Gramine Direct"))
            throw new InvalidOperationException("Stale process status retained");

        stub.ReportState = "unavailable";
        Click(window, "Проверки");
        Expect(window, "Снимок хоста недоступен");
        Expect(window, "Скоро истекает");
        Expect(window, "RAG · доступ к каталогу");
        Expect(window, "Нарушение");
        Expect(window, "Подтверждено");
        Capture(window, output, "checks");
        stub.ReportState = "forbidden";
        Click(window, "Обновить");
        Expect(window, "Недостаточно прав для просмотра раздела");
        if (Descendants(window).OfType<TextBlock>().Any(x => x.Text == "Скоро истекает"))
            throw new InvalidOperationException("Previous measurements visible after denial");
        stub.ReportState = "ok";
        Click(window, "База знаний");
        Expect(window, "Нормативный акт");
        Expect(window, "#3   ·   Основная   ·   Акт");
        var search = Descendants(window).OfType<TextBox>().Single(x => x.IsVisible);
        search.Text = string.Concat(Enumerable.Repeat("Тарифы", 15));
        Capture(window, output, "catalog");
        Click(window, "Найти");
        Expect(window, "Нет записей");
        search.Text = "";
        Click(window, "Архив");
        Expect(window, "Нет записей");
        Click(window, "Ошибка");
        Expect(window, "Нет записей");
        Click(window, "Редакции");
        Expect(window, "Договор.pdf");
        TestRegistryFilters(window, stub);
        TestRevisionOrigins(window, stub);
        Click(window, "Повторить обработку");
        Expect(window, "Принято в очередь. Обнови карточку для проверки.");
        Click(window, "Переиндексировать");
        Expect(window, "Принято в очередь. Обнови карточку для проверки.");
        Click(window, "История RAG");
        Expect(window, "Основание   Изменение регламента");
        Capture(window, output, "history");
        window.Width = original;
    }

    /// <summary>Проверяет форму ручного основания, лимит 500 символов и передачу структурированных полей в /api/local/process.</summary>
    private static void TestManualUploadOrigin(MainWindow window, ApiStub stub)
    {
        Click(window, "Добавить основание для загрузки");
        var reasonBox = Descendants(window).OfType<TextBox>()
            .Single(b => AutomationProperties.GetName(b).StartsWith("Основание для реестра редакций", StringComparison.Ordinal));
        var commentBox = Descendants(window).OfType<TextBox>()
            .Single(b => AutomationProperties.GetName(b).StartsWith("Комментарий оператора", StringComparison.Ordinal));
        var langBox = Descendants(window).OfType<ComboBox>()
            .Single(b => AutomationProperties.GetName(b) == "Язык основания");
        if (reasonBox.MaxLength != 500 || commentBox.MaxLength != 500)
            throw new InvalidOperationException("Upload origin text boxes must enforce 500-character limit");
        reasonBox.Text = "Обновление тарифов";
        commentBox.Text = "Проверено юристом";
        langBox.SelectedIndex = 1;
        Pump(window);
        Expect(window, "18 / 500");
        Expect(window, "17 / 500");
        Click(window, "Убрать основание");
        if (reasonBox.Text.Length != 0 || commentBox.Text.Length != 0)
            throw new InvalidOperationException("Closing origin form did not clear fields");

        var directory = Directory.CreateTempSubdirectory();
        var filePath = Path.Combine(directory.FullName, "Тариф.pdf");
        try
        {
            File.WriteAllText(filePath, "sample");
            stub.CompleteImmediate = true;
            string longReason = new string('R', 550);
            window.QueueFiles([(filePath, "bank")], longReason, "en", "  Комментарий оператора  ");
            Pump(window);
            var form = stub.LastUploadForm;
            if (!form.TryGetValue("source_type", out var src) || src != "manual"
                || !form.TryGetValue("reason", out var reason) || reason.Length != 500
                || !form.TryGetValue("reason_language", out var lang) || lang != "en"
                || !form.TryGetValue("operator_comment", out var comment) || comment != "Комментарий оператора"
                || form.ContainsKey("request_ids"))
                throw new InvalidOperationException("Manual upload origin fields were not sent as expected");
        }
        finally
        {
            stub.CompleteImmediate = false;
            File.Delete(filePath);
            directory.Delete();
        }
    }

    /// <summary>Проверяет совместное применение 6 фильтров реестра редакций и кнопку «Сбросить».</summary>
    private static void TestRegistryFilters(MainWindow window, ApiStub stub)
    {
        ComboBox Combo(string name) => Descendants(window).OfType<ComboBox>()
            .Single(b => b.IsVisible && AutomationProperties.GetName(b) == name);
        TextBox Input(string name) => Descendants(window).OfType<TextBox>()
            .Single(b => b.IsVisible && AutomationProperties.GetName(b) == name);

        Combo("Источник загрузки").SelectedIndex = 2; // agent_request
        Combo("Инициировавший агент").SelectedIndex = 2; // bank
        Input("Идентификатор заявки").Text = "12";
        Combo("Наличие основания").SelectedIndex = 1; // true
        Input("Загрузивший администратор").Text = "admin";
        Input("Загружено с (UTC)").Text = "2026-12-01T00:00:00Z";
        Input("Загружено до (UTC)").Text = "2026-12-31T23:59:59Z";
        Click(window, "Применить");

        var query = stub.LastRegistryQuery;
        foreach (var expected in new[]
        {
            "limit=20", "offset=0", "source_type=agent_request", "agent_name=bank",
            "request_id=12", "has_justification=true", "uploaded_by=admin",
            "uploaded_from=2026-12-01T00%3A00%3A00Z", "uploaded_to=2026-12-31T23%3A59%3A59Z"
        })
        {
            if (!query.Contains(expected, StringComparison.Ordinal))
                throw new InvalidOperationException($"Missing registry filter parameter: {expected} in {query}");
        }

        Click(window, "Сбросить");
        if (Combo("Источник загрузки").SelectedIndex != 0
            || Combo("Инициировавший агент").SelectedIndex != 0
            || Input("Идентификатор заявки").Text.Length != 0
            || Combo("Наличие основания").SelectedIndex != 0
            || Input("Загрузивший администратор").Text.Length != 0
            || Input("Загружено с (UTC)").Text.Length != 0
            || Input("Загружено до (UTC)").Text.Length != 0)
            throw new InvalidOperationException("Reset did not clear all 6 registry filters");
        if (stub.LastRegistryQuery != "?limit=20&offset=0")
            throw new InvalidOperationException($"Unexpected query after reset: {stub.LastRegistryQuery}");
    }

    /// <summary>Проверяет раздел «Основания загрузки» в карточке редакции, пагинацию и пустое историческое состояние.</summary>
    private static void TestRevisionOrigins(MainWindow window, ApiStub stub)
    {
        stub.RevisionOriginsMode = "rich";
        Click(window, "Карточка");
        Expect(window, "Показана только часть документа. Чтобы получить полный файл, нажми «Сохранить оригинал».");
        if (!Descendants(window).OfType<Expander>().Any(e => e.Header as string == "Замечания"))
            throw new InvalidOperationException("Missing document details");
        Expect(window, "Ручная загрузка");
        Expect(window, "Заявка агента");
        Expect(window, "RU: Нужен регламент по банковским счетам.");
        Expect(window, "EN: Bank account regulation is required.");
        Expect(window, "Обновление вручную [RU]");
        Expect(window, "Комментарий оператора: Согласовано с юристом");
        Expect(window, "Без текста обоснования");
        Expect(window, "Комментарий оператора: Только комментарий без текста обоснования");
        Expect(window, "1–20 / 25");

        Click(window, "Следующая страница оснований");
        if (!stub.LastRevisionDetailQuery.Contains("origins_limit=20&origins_offset=20", StringComparison.Ordinal))
            throw new InvalidOperationException($"Origins next page query mismatch: {stub.LastRevisionDetailQuery}");
        Expect(window, "21–25 / 25");
        Expect(window, "Страница 2 оснований [EN]");

        Click(window, "Предыдущая страница оснований");
        if (!stub.LastRevisionDetailQuery.Contains("origins_limit=20&origins_offset=0", StringComparison.Ordinal))
            throw new InvalidOperationException($"Origins previous page query mismatch: {stub.LastRevisionDetailQuery}");

        stub.RevisionOriginsMode = "empty";
        Click(window, "Карточка");
        Expect(window, "Основание не указано");
        stub.RevisionOriginsMode = "rich";
    }

    /// <summary>Проверяет отображение linked_revisions, частичное одобрение заявок и передачу request_id в очередь.</summary>
    private static void TestAgentRequestsOriginsAndPartial(MainWindow window, ApiStub stub)
    {
        stub.IncludeProcessedRequests = true;
        Click(window, "Обновить");
        Expect(window, "Обработанные заявки");
        Expect(window, "Редакция 12345678");
        Expect(window, "Отклонена");
        if (!Descendants(window).OfType<TextBlock>().Any(t => t.IsVisible && t.Text.Contains("Отклонил: auditor_lead", StringComparison.Ordinal)))
            throw new InvalidOperationException("Rejected request metadata (rejected_by) not displayed");

        var directory = Directory.CreateTempSubdirectory();
        var file12 = Path.Combine(directory.FullName, "Заявка12.pdf");
        var file15 = Path.Combine(directory.FullName, "Заявка15.pdf");
        try
        {
            File.WriteAllText(file12, "sample");
            File.WriteAllText(file15, "sample");
            stub.CompleteImmediate = true;
            stub.PartialApprove = true;
            int before = stub.UploadCount;
            window.SubmitApprovedUploadsAsync(
                [(12, "bank", file12), (15, "invest", file15)],
                operatorComment: "Согласовано комитетом",
                navigateOnFullSuccess: false).GetAwaiter().GetResult();
            Pump(window);
            if (stub.UploadCount != before + 1)
                throw new InvalidOperationException($"Partial approval must queue only approved request, got {stub.UploadCount - before}");
            var form = stub.LastUploadForm;
            if (!form.TryGetValue("source_type", out var src) || src != "agent_request"
                || !form.TryGetValue("request_ids", out var reqIds) || reqIds != "12"
                || !form.TryGetValue("operator_comment", out var comment) || comment != "Согласовано комитетом"
                || form.ContainsKey("reason"))
                throw new InvalidOperationException("Agent request upload did not pass structured origin fields");
            Expect(window, "Заявка #12: одобрена\nЗаявка #15: ошибка (already_processed)");
        }
        finally
        {
            stub.PartialApprove = false;
            stub.CompleteImmediate = false;
            stub.IncludeProcessedRequests = false;
            File.Delete(file12);
            File.Delete(file15);
            directory.Delete();
        }
    }

    /// <summary>Сравнивает вертикальные центры счётчика и кнопок после компоновки окна.</summary>
    private static void TestRequestCountAlignment(MainWindow window, string countText)
    {
        var count = Descendants(window).OfType<TextBlock>().Single(label => label.IsVisible && label.Text == countText);
        var toolbar = (DockPanel)((FrameworkElement)count.Parent).Parent;
        double countCenter = count.TranslatePoint(new Point(0, count.ActualHeight / 2), window).Y;
        foreach (var caption in new[] { "Одобрить", "Отклонить", "Обновить" })
        {
            var button = Descendants(toolbar).OfType<Button>().Single(control => control.IsVisible && Equals(control.Content, caption));
            double buttonCenter = button.TranslatePoint(new Point(0, button.ActualHeight / 2), window).Y;
            if (Math.Abs(countCenter - buttonCenter) > 1)
                throw new InvalidOperationException("Счётчик не выровнен по центру кнопок.");
        }
    }

    /// <summary>Проверяет доступность легенды и порядок пояснений к трём сегментам.</summary>
    private static void TestHealthLegend(MainWindow window)
    {
        var info = Descendants(window).OfType<Button>()
            .Single(button => AutomationProperties.GetName(button) == "Пояснение к индикаторам");
        string[] expected =
        [
            "Индикаторы слева направо",
            "1. Подключение к серверу",
            "2. Проверка сертификата",
            "3. Активные задачи и обработка документов"
        ];
        if (!info.IsVisible || !info.Focusable || info.ToolTip is not ToolTip { Content: StackPanel labels } tooltip
            || !labels.Children.OfType<TextBlock>().Select(label => label.Text).SequenceEqual(expected))
            throw new InvalidOperationException("Легенда отсутствует или нарушен порядок индикаторов.");
        Click(window, "Пояснение к индикаторам");
        if (!tooltip.IsOpen) throw new InvalidOperationException("Легенда не открылась по нажатию.");
        Click(window, "Пояснение к индикаторам");
        if (tooltip.IsOpen) throw new InvalidOperationException("Легенда не закрылась по повторному нажатию.");
        Click(window, "Пояснение к индикаторам");
        var outside = new MouseButtonEventArgs(Mouse.PrimaryDevice, Environment.TickCount, MouseButton.Left)
        {
            RoutedEvent = UIElement.PreviewMouseDownEvent
        };
        window.RaiseEvent(outside);
        Pump(window);
        if (tooltip.IsOpen || outside.Handled)
            throw new InvalidOperationException("Внешнее нажатие не закрыло легенду или было перехвачено.");
    }

    /// <summary>Проверяет передачу всей пачки, независимость настроек, отмену и восстановление.</summary>
    private static void TestQueue(MainWindow window, ApiStub stub, string? output)
    {
        var directory = Directory.CreateTempSubdirectory();
        var files = Enumerable.Range(1, 10).Select(i => $"Тарифы {i}.pdf")
            .Select(name => Path.Combine(directory.FullName, name)).ToArray();
        try
        {
            foreach (var path in files) File.WriteAllText(path, "sample");
            window.QueueFiles(files.Select(path => (path, "bank")));
            Pump(window);
            if (stub.UploadCount != files.Length) throw new InvalidOperationException("UI held back documents");
            Expect(window, "В ожидании");
            Click(window, "Настройки");
            Descendants(window).OfType<TextBox>()
                .Single(b => AutomationProperties.GetName(b) == "Одновременно на этом компьютере").Text = "1";
            var transfers = Descendants(window).OfType<TextBox>()
                .Single(b => AutomationProperties.GetName(b) == "Одновременные передачи на сервер");
            if (transfers.Text != "3") throw new InvalidOperationException("Missing transfer default");
            transfers.Text = "9";
            Click(window, "Сохранить выбор");
            Expect(window, "Укажи число файлов от 1 до 8.");
            transfers.Text = "5";
            Click(window, "Сохранить выбор");
            Click(window, "Назад");
            stub.First.SetResult();
            WaitForSent(1);
            Expect(window, "В ожидании");
            stub.Second.SetResult();
            WaitForSent(2);
            Expect(window, "\nИстекло время обработки");
            Click(window, "Настройки");
            Descendants(window).OfType<RadioButton>().Single(b => b.Content as string == "На сервере").IsChecked = true;
            Click(window, "Сохранить выбор");
            Click(window, "Назад");
            if (stub.UploadCount != files.Length) throw new InvalidOperationException("Resent documents");
            stub.Complete.SetResult();
            WaitForSent(files.Length);
            void WaitForSent(int count)
            {
                var timeout = System.Diagnostics.Stopwatch.StartNew();
                while (timeout.Elapsed < TimeSpan.FromSeconds(5))
                {
                    Pump(window);
                    if (Descendants(window).OfType<TextBlock>().Count(t => t.Text == "Отправлено") == count) return;
                }
                throw new InvalidOperationException($"Expected {count} finished uploads");
            }
            if (stub.UploadCount != files.Length)
                throw new InvalidOperationException($"Queue did not finish: {stub.UploadCount}");
            Expect(window, "Оригинал отправлен на сервер");
            Expect(window, "Документ передан на сервер для завершения обработки");
            Expect(window, "Результат локальной обработки отправлен");
            Capture(window, output, "queue");
            stub.CheckRecovery = true;
            window.QueueFiles([(files[0], "bank")]);
            Pump(window);
            Click(window, "Отменить");
            Expect(window, "Отменено");
            Click(window, "Повторить");
            Expect(window, "Статус неизвестен");
            Click(window, "Проверить редакцию");
            Expect(window, "Договор.pdf");
            if (stub.UploadCount != files.Length + 2) throw new InvalidOperationException("Repeated accepted upload");
            var again = Descendants(window).OfType<Button>().First(b => b.IsVisible && b.Content as string == "Загрузить заново");
            again.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
            Pump(window);
            if (!stub.NewUpload) throw new InvalidOperationException("Missing explicit new operation");
            Expect(window, "Завершено");
            stub.CheckRecovery = false;
        }
        finally
        {
            foreach (var file in files) File.Delete(file);
            directory.Delete();
        }
    }

    /// <summary>Проверяет ограничение адресов, защиту запросов и разбор нескольких событий SSE.</summary>
    private static void TestTransport(LocalApi api)
    {
        foreach (var path in new[] { "https://example.invalid/api/local/auth/status", "/api/local/../other" })
        {
            try
            {
                api.GetAsync(path).GetAwaiter().GetResult();
                throw new InvalidOperationException("Invalid URI accepted");
            }
            catch (ArgumentException) { }
        }
        Task.Run(async () =>
        {
            var states = new List<string?>();
            await foreach (var data in api.ProgressAsync("demo", default)) states.Add(data.GetProperty("status").GetString());
            if (!states.SequenceEqual(["processing", "completed"])) throw new InvalidOperationException("Invalid SSE");
        }).GetAwaiter().GetResult();
    }

    /// <summary>Проверяет фактические и справочные маршруты, статусы, фильтр и масштаб общей карты.</summary>
    private static void TestTopology(Window window, string? output, double originalWidth)
    {
        var board = Descendants(window).OfType<ScrollViewer>()
            .Single(x => AutomationProperties.GetName(x) == "Карта Docker");
        if (HasOuterScroll(board))
            throw new InvalidOperationException("The network page can still scroll independently of the map");
        var canvas = (Canvas)board.Content;
        var scale = (ScaleTransform)canvas.LayoutTransform;
        if (scale.ScaleX >= 1 || canvas.Width * scale.ScaleX > board.ViewportWidth + 1
            || canvas.Height * scale.ScaleX > board.ViewportHeight + 1)
            throw new InvalidOperationException("Map does not open at overview scale");
        Click(window, "Исходный масштаб");
        if (scale.ScaleX != 1) throw new InvalidOperationException("Actual size did not set 100 percent");
        var strokes = canvas.Children.OfType<System.Windows.Shapes.Path>()
            .Where(x => !string.IsNullOrEmpty(AutomationProperties.GetName(x))).ToArray();
        System.Windows.Shapes.Path Edge(string name) => strokes.Single(x => AutomationProperties.GetName(x) == name);
        var live = Edge("agent-runtime → caddy-rag");
        var documented = Edge("caddy-app → app-server");
        var socket = Edge("app-server → admin-device-renewal");
        var ingress = Edge("outside → caddy-app");
        var egressOauth = Edge("vertex-egress-1 → google-oauth");
        var egressVertex = Edge("vertex-egress-1 → google-vertex");
        if (ingress.StrokeDashArray.Count == 0 || egressOauth.StrokeDashArray.Count == 0 || egressVertex.StrokeDashArray.Count == 0)
            throw new InvalidOperationException("Documented external boundaries are marked as observed");
        Expect(window, "Анклав · Gramine Direct");
        Expect(window, "Выпуск сертификатов");
        Expect(window, "Не запущен");
        if (canvas.Width / canvas.Height is < 1.65 or > 2.15)
            throw new InvalidOperationException("Map arrangement is no longer widescreen");
        if (live.StrokeDashArray.Count != 0 || documented.StrokeDashArray.Count == 0 || socket.StrokeDashArray.Count == 0)
            throw new InvalidOperationException("Network observation and reference were conflated");
        if (strokes.Any(x => AutomationProperties.GetName(x) == "redis-server → chromadb-server")
            || strokes.Any(x => AutomationProperties.GetName(x).Contains("optional-connector")))
            throw new InvalidOperationException("Map inferred undocumented or stopped connection");
        if (canvas.Width <= board.ViewportWidth || canvas.Height <= board.ViewportHeight)
            throw new InvalidOperationException("Map cannot be explored at native scale");
        Expect(window, "running  ·  healthy");
        Expect(window, "running  ·  unhealthy");
        Expect(window, "exited (0)");
        var filter = Descendants(window).OfType<CheckBox>().Single(x => x.Content as string == "Только замеченные");
        filter.IsChecked = true;
        Pump(window);
        if (live.Visibility != Visibility.Visible || documented.Visibility != Visibility.Collapsed
            || socket.Visibility != Visibility.Collapsed)
            throw new InvalidOperationException("Observed filter has incorrect scope");
        Click(window, "Обновить");
        if (Descendants(window).OfType<CheckBox>().Single(x => x.Content as string == "Только замеченные").IsChecked != true)
            throw new InvalidOperationException("Map filter was reset on refresh");
        board = Descendants(window).OfType<ScrollViewer>().Single(x => AutomationProperties.GetName(x) == "Карта Docker");
        canvas = (Canvas)board.Content;
        if (((ScaleTransform)canvas.LayoutTransform).ScaleX != 1)
            throw new InvalidOperationException("Refresh reset the manually selected scale");
        filter = Descendants(window).OfType<CheckBox>().Single(x => x.Content as string == "Только замеченные");
        filter.IsChecked = false;
        window.Width = Math.Max(1500, originalWidth);
        window.Height = 980;
        Pump(window);
        Capture(window, output, "docker-map-native");
        Click(window, "Показать всю карту");
        board = Descendants(window).OfType<ScrollViewer>().Single(x => AutomationProperties.GetName(x) == "Карта Docker");
        canvas = (Canvas)board.Content;
        scale = (ScaleTransform)canvas.LayoutTransform;
        if (scale.ScaleX >= 1) throw new InvalidOperationException("Map didn't fit the viewport");
        Capture(window, output, "docker-map-fit");
        if (board.HorizontalScrollBarVisibility != ScrollBarVisibility.Hidden
            || board.VerticalScrollBarVisibility != ScrollBarVisibility.Hidden)
            throw new InvalidOperationException("Map viewport displays scroll bars");
        if (Descendants(window).OfType<Button>().Any(button => AutomationProperties.GetName(button) == "Увеличить масштаб")
            || Descendants(window).OfType<Expander>().Any()
            || Descendants(window).OfType<TextBlock>().Any(block => block.Text.StartsWith("Перетащи карту")))
            throw new InvalidOperationException("Map retains removed interface elements");
        Click(window, "Исходный масштаб");
        if (scale.ScaleX != 1) throw new InvalidOperationException("Actual size did not restore scale");
        board.ScrollToHorizontalOffset(50);
        board.ScrollToVerticalOffset(50);
        Pump(window);
        if (board.HorizontalOffset <= 0 || board.VerticalOffset <= 0)
            throw new InvalidOperationException("The map lost its own panning viewport");
        window.Height = 790;
        window.Width = originalWidth;
    }

    /// <summary>Проверяет, можно ли прокрутить надстройку вокруг виджета.</summary>
    private static bool HasOuterScroll(DependencyObject widget)
    {
        for (var parent = VisualTreeHelper.GetParent(widget); parent != null; parent = VisualTreeHelper.GetParent(parent))
            if (parent is ScrollViewer) return true;
        return false;
    }

    /// <summary>Проверяет причину отказа и доступность нового запроса в диалоге регистрации.</summary>
    private static void TestEnrollmentFailures(MainWindow window, ApiStub stub)
    {
        foreach (bool supported in new[] { false, true })
        {
            string reason = supported ? "Нужен аппаратный ключ сертификата." : "Недоступен TPM.";
            stub.Enrollment = JsonSerializer.Serialize(new { supported, active = false, reason });
            var inspection = window.Dispatcher.InvokeAsync(() =>
            {
                var dialog = window.OwnedWindows.OfType<Window>().Single();
                try
                {
                    Pump(dialog);
                    Expect(dialog, reason);
                    bool canRequest = Descendants(dialog).OfType<Button>().Any(button =>
                        button.IsVisible && button.IsEnabled && button.Content as string == "Создать запрос на сертификат");
                    if (canRequest != supported) throw new InvalidOperationException("Unexpected enrollment action");
                }
                finally { dialog.Close(); }
            }, DispatcherPriority.ApplicationIdle);
            Click(window, "Сертификат устройства");
            inspection.Task.GetAwaiter().GetResult();
        }
    }

    /// <summary>Завершает отложенную компоновку после замены содержимого страницы.</summary>
    private static void Pump(Window window)
    {
        window.UpdateLayout();
        window.Dispatcher.Invoke(() => { }, DispatcherPriority.ApplicationIdle);
        window.UpdateLayout();
    }

    /// <summary>Перечисляет визуальные элементы страницы и шаблонов WPF.</summary>
    private static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (var descendant in Descendants(child)) yield return descendant;
        }
    }

    /// <summary>Проверяет наличие текста на текущей странице.</summary>
    private static void Expect(Window window, string text)
    {
        if (!Descendants(window).OfType<TextBlock>().Any(block => block.Text == text && block.IsVisible))
            throw new InvalidOperationException($"Missing label: {text}");
    }

    /// <summary>Находит доступное действие по заголовку или имени автоматизации.</summary>
    private static void Click(Window window, string name)
    {
        var button = Descendants(window).OfType<Button>().SingleOrDefault(button =>
            button.IsVisible && button.IsEnabled && (button.Content as string == name || AutomationProperties.GetName(button) == name));
        if (button is null) throw new InvalidOperationException($"Missing action: {name}");
        button.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        Pump(window);
    }

    /// <summary>При наличии каталога сохраняет только тестовые экраны, сформированные локальной заглушкой.</summary>
    private static void Capture(Window window, string? output, string name)
    {
        if (output is null) return;
        var content = (FrameworkElement)window.Content;
        if (!content.LayoutTransform.Value.IsIdentity)
            content = (FrameworkElement)VisualTreeHelper.GetParent(content);
        var bitmap = new RenderTargetBitmap((int)content.ActualWidth, (int)content.ActualHeight, 96, 96, PixelFormats.Pbgra32);
        var rendered = new DrawingVisual();
        using (var context = rendered.RenderOpen())
        {
            var bounds = new Rect(content.RenderSize);
            context.DrawRectangle(window.Background, null, bounds);
            context.DrawRectangle(new VisualBrush(content) { ViewboxUnits = BrushMappingMode.Absolute, Viewbox = bounds }, null, bounds);
        }
        bitmap.Render(rendered);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        Directory.CreateDirectory(output);
        using var file = File.Create(Path.Combine(output, $"{name}.png"));
        encoder.Save(file);
    }

    /// <summary>Имитирует только локальный HTTP-контракт штатного клиента.</summary>
    private sealed class ApiStub : HttpMessageHandler
    {
        public string Enrollment { get; set; } = """{"supported":false,"active":false}""";
        public bool LoggedIn { get; private set; }
        public bool Renewed { get; private set; }
        public bool InvalidRequest { get; private set; }
        public bool Disconnected { get; set; }
        public TaskCompletionSource? RequestsReady { get; set; }
        public HttpStatusCode? RequestError { get; set; }
        public bool LongRequest { get; set; }
        public bool IncludeProcessedRequests { get; set; }
        public bool PartialApprove { get; set; }
        public bool CompleteImmediate { get; set; }
        public string RevisionOriginsMode { get; set; } = "empty";
        public string LastRegistryQuery { get; private set; } = "";
        public string LastRevisionDetailQuery { get; private set; } = "";
        public Dictionary<string, string> LastUploadForm { get; private set; } = [];
        public string ReportState { get; set; } = "ok";
        public bool HideIngressFromCatalog { get; set; }
        public bool NewUpload { get; private set; }
        public bool CheckRecovery { get; set; }
        private readonly TaskCompletionSource cancelledJob = new();
        public int UploadCount { get; private set; }
        public bool Configured { get; private set; }
        public bool Installed { get; private set; }
        public TaskCompletionSource Download { get; private set; } = new();
        private bool cancelInstall;
        private int transferLimit = 3;
        private int serverLimit = 1;
        /// <summary>Задаёт правила редактирования отдельного параметра в заглушке.</summary>
        private static object Rule(int value, bool editable = true, int max = 32) => new { value, min = 1, max, unit = "files", editable };
        public bool DenyLimitWrite { get; set; }
        private int localLimit = 1;
        private string location = "server";
        public TaskCompletionSource First { get; } = new();
        public TaskCompletionSource Second { get; } = new();
        public TaskCompletionSource Complete { get; set; } = new();
        private readonly System.Collections.Concurrent.ConcurrentQueue<CancellationToken> streams = new();
        public int StreamsStarted => streams.Count;
        public int Cancelled => streams.Count(t => t.IsCancellationRequested);

        /// <summary>Проверяет адрес, метод, секрет и содержание формы входа.</summary>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            var uri = request.RequestUri!;
            if (uri.GetLeftPart(UriPartial.Authority) != "http://127.0.0.1:54321"
                || !request.Headers.TryGetValues("X-Local-Secret", out var values) || values.Single() != "isolated-test")
                InvalidRequest = true;
            string result;
            if (request.Method == HttpMethod.Get && uri.AbsolutePath.StartsWith("/api/local/monitoring", StringComparison.Ordinal))
            {
                if (ReportState == "forbidden") return new HttpResponseMessage(HttpStatusCode.Forbidden);
                if (ReportState is "legacy" or "stopped") return new HttpResponseMessage(HttpStatusCode.BadGateway);
                string? monitoringJson = uri.AbsolutePath switch
                {
                    "/api/local/monitoring" when uri.Query.Contains("include_logs=false", StringComparison.Ordinal) =>
                        HomeReportJson(ReportState),
                    "/api/local/monitoring/resources" => ResourcesJson(ReportState),
                    "/api/local/monitoring/services" => ServicesJson(ReportState),
                    "/api/local/monitoring/topology" => TopologyJson(ReportState, HideIngressFromCatalog),
                    "/api/local/monitoring/logs" => LogsJson(ReportState, uri.Query),
                    "/api/local/monitoring/checks" => ChecksJson(ReportState),
                    "/api/local/monitoring/enclave" => EnclaveJson(ReportState),
                    _ => null
                };
                if (monitoringJson is null)
                {
                    InvalidRequest = true;
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
                }
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(monitoringJson) };
            }
            if (request.Method == HttpMethod.Get && uri.AbsolutePath == "/api/local/documents/registry")
            {
                LastRegistryQuery = uri.Query;
                var revision = new
                {
                    revision_id = "12345678-1234-1234-1234-123456789abc", filename = "Договор.pdf",
                    stage = "publication", publication = "published", legal_status = "applicable"
                };
                var payload = JsonSerializer.Serialize(new { total = 1, items = new[] { revision } });
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(payload) };
            }
            if (request.Method == HttpMethod.Get && uri.AbsolutePath == "/api/local/documents/registry/12345678-1234-1234-1234-123456789abc")
            {
                LastRevisionDetailQuery = uri.Query;
                int originsOffset = int.TryParse(QueryValue(uri.Query, "origins_offset"), out var parsedOff) ? parsedOff : 0;
                int originsTotal = RevisionOriginsMode == "rich" ? 25 : 0;
                object[] origins = RevisionOriginsMode != "rich"
                    ? Array.Empty<object>()
                    : originsOffset == 0
                        ? new object[]
                        {
                            new
                            {
                                origin_id = "orig-1", upload_id = "up-1", source_type = "agent_request",
                                request_id = 12L, request_status = "approved", request_version = 2,
                                agent_name = "bank",
                                document_name_ru = "Регламент счетов", document_name_en = "Account regulation",
                                justification_ru = "Нужен регламент по банковским счетам.",
                                justification_en = "Bank account regulation is required.",
                                operator_comment = "Согласовано с юристом",
                                has_justification = true, uploaded_by = "admin",
                                uploaded_at = "2026-12-12T10:00:00Z", approved_by = "lead",
                                approved_at = "2026-12-12T09:55:00Z"
                            },
                            new
                            {
                                origin_id = "orig-2", upload_id = "up-2", source_type = "manual",
                                manual_reason = "Обновление вручную", manual_language = "ru",
                                has_justification = true, uploaded_by = "admin",
                                uploaded_at = "2026-12-12T11:00:00Z"
                            },
                            new
                            {
                                origin_id = "orig-3", upload_id = "up-3", source_type = "manual",
                                manual_reason = (string?)null, manual_language = (string?)null,
                                operator_comment = "Только комментарий без текста обоснования",
                                has_justification = false, uploaded_by = "admin",
                                uploaded_at = "2026-12-12T11:05:00Z"
                            }
                        }.Concat(Enumerable.Range(4, 17).Select(i => (object)new
                        {
                            origin_id = $"orig-{i}", upload_id = $"up-{i}", source_type = "manual",
                            manual_reason = $"Дополнение {i}", manual_language = "ru",
                            has_justification = true, uploaded_by = "admin",
                            uploaded_at = "2026-12-12T11:00:00Z"
                        })).ToArray()
                        : Enumerable.Range(21, 5).Select(i => (object)new
                        {
                            origin_id = $"orig-{i}", upload_id = $"up-{i}", source_type = "manual",
                            manual_reason = i == 21 ? "Страница 2 оснований" : $"Дополнение {i}",
                            manual_language = "en",
                            has_justification = true, uploaded_by = "admin",
                            uploaded_at = "2026-12-12T12:00:00Z"
                        }).ToArray();
                var detail = new
                {
                    revision_id = "12345678-1234-1234-1234-123456789abc", filename = "Договор.pdf",
                    stage = "publication", publication = "published", legal_status = "applicable",
                    text = "Договор", truncated = true, issues = new[] { "Проверить" },
                    origins_total = originsTotal, origins
                };
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(JsonSerializer.Serialize(detail)) };
            }
            switch ($"{request.Method} {uri.PathAndQuery}")
            {
                case "POST /api/local/documents/processing-limit":
                    var requestedLimit = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token))
                        .GetProperty("limit").GetInt32();
                    if (!LoggedIn || requestedLimit != (DenyLimitWrite ? 2 : 4)) InvalidRequest = true;
                    if (DenyLimitWrite) return new HttpResponseMessage(HttpStatusCode.Forbidden);
                    serverLimit = requestedLimit;
                    goto case "GET /api/local/documents/processing-limit";
                case "GET /api/local/documents/processing-limit":
                    result = JsonSerializer.Serialize(new { limit = serverLimit, limits = new { server = Rule(serverLimit, !DenyLimitWrite) } });
                    break;
                case "GET /api/local/workstation/progress?model=qwen2.5-7b":
                    result = """{"file":"qwen.gguf","received":1048576,"total":2097152}""";
                    break;
                case "POST /api/local/workstation/cancel":
                    var cancelBody = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token));
                    if (cancelBody.GetProperty("model").GetString() != "qwen2.5-7b") InvalidRequest = true;
                    cancelInstall = true;
                    Download.TrySetResult();
                    result = """{"cancelled":true,"model":"qwen2.5-7b"}""";
                    break;
                case "POST /api/local/workstation":
                    var settings = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token));
                    if (settings.GetProperty("model").GetString() != "qwen2.5-7b"
                        || settings.GetProperty("transfer_limit").GetInt32() != (LoggedIn ? 5 : 3)
                        || settings.GetProperty("limit").GetInt32() != (LoggedIn ? 1 : 2)) InvalidRequest = true;
                    switch (settings.GetProperty("action").GetString())
                    {
                        case "save":
                            Configured = true;
                            localLimit = settings.GetProperty("limit").GetInt32();
                            transferLimit = settings.GetProperty("transfer_limit").GetInt32();
                            location = settings.GetProperty("location").GetString()!;
                            break;
                        case "install":
                            await Download.Task.WaitAsync(token);
                            if (cancelInstall)
                            {
                                cancelInstall = false;
                                Download = new();
                                return new HttpResponseMessage(HttpStatusCode.Conflict)
                                {
                                    Content = new StringContent("""{"detail":"Установка модели отменена."}""")
                                };
                            }
                            Installed = true;
                            break;
                        case "verify": break;
                        default: InvalidRequest = true; break;
                    }
                    goto case "GET /api/local/workstation";
                case "GET /api/local/workstation":
                    result = JsonSerializer.Serialize(new
                    {
                        configured = Configured, location,
                        effective_location = Configured ? location : "server",
                        effective_model = Configured ? "qwen2.5-7b" : "qwen3-1.7b",
                        recommended_model_name = "qwen3-1.7b",
                        limits = new { local = Rule(localLimit), transfer = Rule(transferLimit, max: 8) },
                        model = Configured ? "qwen2.5-7b" : "qwen3-1.7b", limit = localLimit,
                        recommended_location = "server", recommended_model = "qwen3-1.7b",
                        summary = "Тест", message = "", benchmark = "",
                        models = new[] { "qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b" }.Select(id =>
                        {
                            bool installed = Installed && id == "qwen2.5-7b";
                            return new
                            {
                                id, name = id, size = 5000000000L, size_bytes = 5000000000L,
                                installed, available = true, compatible = true, ready_for_local = installed,
                                actions_local = installed
                                    ? new[] { "repair", "verify", "benchmark", "rollback", "remove" }
                                    : new[] { "install" },
                                actions_server = installed
                                    ? new[] { "verify", "benchmark", "rollback", "remove" }
                                    : Array.Empty<string>(),
                                in_progress = false, cancellable = false,
                                provider = "huggingface"
                            };
                        })
                    });
                    break;
                case "GET /ipc/state":
                    result = JsonSerializer.Serialize(new
                    {
                        instance_id = "test", session_id = LoggedIn ? "in" : "out", sequence = 1,
                        updated_at = DateTimeOffset.UtcNow, authenticated = LoggedIn,
                        mtls_verified = LoggedIn && !Disconnected ? (bool?)true : null,
                        connection = ConnectionPayload(),
                        renewal = RenewalPayload()
                    });
                    break;
                case "GET /ipc/events?instance_id=test&session_id=in&after=1":
                case "GET /ipc/events?instance_id=test&session_id=out&after=1":
                    await Task.Delay(Timeout.Infinite, token);
                    result = "";
                    break;
                case "POST /api/local/auth/login":
                    var data = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token));
                    LoggedIn = data.GetProperty("username").GetString() == "admin"
                        && data.GetProperty("server_url").GetString() == "https://admin.finance-ai.site"
                        && data.GetProperty("password").GetString() == "example";
                    result = """{"status":"ok"}""";
                    break;
                case "GET /api/local/security/enrollment":
                    result = Enrollment;
                    break;
                case "POST /api/local/security/enrollment/renew":
                    Renewed = LoggedIn;
                    result = """{"status":"not_due"}""";
                    break;
                case "POST /api/local/auth/mtls/probe":
                    result = JsonSerializer.Serialize(new
                    {
                        authenticated = LoggedIn,
                        connected = LoggedIn && !Disconnected,
                        certificate_verified = LoggedIn && !Disconnected ? (bool?)true : null,
                        connection_state = !LoggedIn ? "unknown" : Disconnected ? "unreachable" : "connected",
                        reason = !LoggedIn ? "unauthenticated" : Disconnected ? "network_error" : "verified",
                        stale = false,
                        checking = false,
                        last_success_at = "2026-12-12T10:00:00+00:00",
                        last_attempt_at = "2026-12-12T10:00:00+00:00",
                        connection = ConnectionPayload(),
                        renewal = RenewalPayload()
                    });
                    break;
                case "GET /api/local/documents?limit=20&offset=0":
                    result = """
                        {"total":1,"items":[{"id":3,"filename":"test.pdf","file_hash":"abc","short_name":"Акт",
                        "system_name":"Нормативный акт","agent_name":"main","status":"completed","created_at":null}]}
                        """;
                    break;
                case "GET /api/local/documents?limit=20&offset=0&status=old_version":
                case "GET /api/local/documents?limit=20&offset=0&status=error":
                    result = """{"total":0,"items":[]}""";
                    break;
                case "POST /api/local/documents/search?limit=20&offset=0":
                    var search = JsonSerializer.Deserialize<JsonElement>(await request.Content!.ReadAsStringAsync(token));
                    if (search.GetProperty("q").GetString() != string.Concat(Enumerable.Repeat("Тарифы", 15)))
                        InvalidRequest = true;
                    result = """{"total":0,"items":[]}""";
                    break;
                case "POST /api/local/documents/registry/12345678-1234-1234-1234-123456789abc/reprocess":
                case "POST /api/local/documents/registry/12345678-1234-1234-1234-123456789abc/reindex":
                    result = """{"status":"queued"}""";
                    break;
                case "GET /api/local/documents/history?limit=20&offset=0":
                    result = """
                        {"total":1,"items":[{"id":1,"created_at":"2026-12-12T10:00:00Z","actor":"admin","action":"delete",
                        "agent_name":"main","collection":"knowledge-main","targets":["Акт"],"target_count":1,
                        "reason":"Изменение регламента","receipt_id":"sample"}]}
                        """;
                    break;
                case "GET /api/local/agent-requests":
                    if (RequestError is { } status) return new HttpResponseMessage(status);
                    if (RequestsReady is { } pending)
                    {
                        await pending.Task.WaitAsync(token);
                        result = "[]";
                        break;
                    }
                    if (IncludeProcessedRequests)
                    {
                        result = """
                            [{"id":5,"agent_name":"bank","status":"pending","version":1,
                            "document_name_ru":"Тарифы на обслуживание счетов","document_name_en":"Account fees",
                            "justification_ru":"Нужна актуальная версия документа для обработки обращений клиентов.",
                            "justification_en":"Requested by the bank agent."},
                            {"id":12,"agent_name":"bank","status":"approved","version":2,
                            "approved_by":"admin","approved_at":"2026-12-12T10:00:00Z",
                            "document_name_ru":"Договор расчётного обслуживания","document_name_en":"Account agreement",
                            "justification_ru":"Запрос на актуализацию договора.",
                            "justification_en":"Request to update the agreement.",
                            "linked_revisions":[{"document_id":"doc-1","revision_id":"12345678-1234-1234-1234-123456789abc","origin_id":"orig-1","uploaded_at":"2026-12-12T10:05:00Z"}]},
                            {"id":13,"agent_name":"invest","status":"rejected","version":2,
                            "rejected_by":"auditor_lead","rejected_at":"2026-12-12T10:30:00Z",
                            "document_name_ru":"Устаревший регламент","document_name_en":"Outdated regulation",
                            "justification_ru":"Запрос на добавление устаревшего документа.",
                            "justification_en":"Request to add an outdated document."}]
                            """;
                        break;
                    }
                    result = """
                        [{"id":5,"agent_name":"bank","status":"pending",
                        "document_name_ru":"Тарифы на обслуживание счетов","document_name_en":"Account fees",
                        "justification_ru":"Нужна актуальная версия документа для обработки обращений клиентов.",
                        "justification_en":"Requested by the bank agent."}]
                        """;
                    if (LongRequest)
                        result = result.Replace("Тарифы на обслуживание счетов",
                            "Тарифы на обслуживание расчётных счетов и проведение переводов для юридических лиц и индивидуальных предпринимателей")
                            .Replace("обращений клиентов.", "обращений клиентов. Проверь дату вступления документа в силу и все приложения к тарифам.");
                    break;
                case "POST /api/local/agent-requests/approve":
                    if (PartialApprove)
                    {
                        result = """
                            {"status":"partial","results":[
                            {"request_id":12,"status":"approved","changed":true,"version":2,"error":null},
                            {"request_id":15,"status":"rejected","changed":false,"version":2,"error":"already_processed"}
                            ]}
                            """;
                    }
                    else
                    {
                        result = """{"status":"ok"}""";
                    }
                    break;
                case "POST /api/local/agent-requests/reject":
                    result = """{"status":"ok"}""";
                    break;
                case "GET /api/local/audit/verify":
                    result = """{"is_valid":true,"total_records":1}""";
                    break;
                case "GET /api/local/audit/logs?limit=5":
                case "GET /api/local/audit/logs?limit=50":
                    result = """
                        {"items":[{"timestamp":"2026-12-12T10:00:00Z","actor":"admin","action":"LOGIN",
                        "status":"SUCCESS","resource":"Workspace","record_hash":"f56facbaad01813b7a"}]}
                        """;
                    break;
                case "POST /api/local/auth/logout":
                    LoggedIn = false;
                    result = """{"status":"ok"}""";
                    break;
                case "GET /api/local/progress/demo":
                    result = "data: {\"status\":\"processing\"}\n\ndata: {\"status\":\"completed\"}\n\n";
                    break;
                case "POST /api/local/process":
                    var uploadIndex = ++UploadCount;
                    var multipart = (MultipartFormDataContent)request.Content!;
                    var fields = new Dictionary<string, string>(StringComparer.Ordinal);
                    foreach (var part in multipart)
                    {
                        var fieldName = part.Headers.ContentDisposition?.Name?.Trim('"');
                        if (!string.IsNullOrEmpty(fieldName) && fieldName != "file")
                            fields[fieldName] = await part.ReadAsStringAsync(token);
                    }
                    LastUploadForm = fields;
                    var encoded = System.Text.Encoding.UTF8.GetString(await multipart.ReadAsByteArrayAsync(token));
                    if (CheckRecovery && cancelledJob.Task.IsCompleted)
                    {
                        if (encoded.Contains("new_upload") && encoded.Contains("\r\n\r\ntrue\r\n"))
                        {
                            if (encoded.Contains("retry_id")) InvalidRequest = true;
                            NewUpload = true;
                            result = """{"job_id":"test-new"}""";
                            break;
                        }
                        if (!encoded.Contains("retry_id") || !encoded.Contains("\r\n\r\ntest-cancel\r\n"))
                            InvalidRequest = true;
                        result = """{"job_id":"test-retry"}""";
                        break;
                    }
                    if (!fields.TryGetValue("source_type", out var srcType) || srcType is not ("manual" or "agent_request")
                        || !encoded.Contains(".pdf\"\r\n") || !encoded.Contains("\r\n\r\nsample\r\n")
                        || encoded.Contains("=?") || !encoded.Any(c => c is >= 'А' and <= 'я')) InvalidRequest = true;
                    result = CompleteImmediate
                        ? """{"job_id":"test-new"}"""
                        : CheckRecovery ? """{"job_id":"test-cancel"}""" : uploadIndex switch
                        {
                            1 => """{"job_id":"test-raw"}""",
                            2 => """{"job_id":"test-fallback"}""",
                            _ => """{"job_id":"test-upload"}"""
                        };
                    break;
                case "POST /api/local/jobs/test-cancel/cancel":
                    cancelledJob.SetResult();
                    result = """{"status":"waiting"}""";
                    break;
                case "GET /api/local/progress/test-cancel":
                    await cancelledJob.Task.WaitAsync(token);
                    result = "data: {\"status\":\"cancelled\"}\n\n";
                    break;
                case "GET /api/local/progress/test-new":
                    result = """
                        data: {"status":"completed","result":{"server_status":"completed","publication_status":"unpublished"}}
                        """ + "\n\n";
                    break;
                case "GET /api/local/progress/test-retry":
                    result = """
                        data: {"status":"transferring"}
                        data: {"status":"receipt"}
                        data: {"status":"server_processing"}
                        data: {"status":"unknown","result":{"revision_id":"12345678-1234-1234-1234-123456789abc"}}
                        """ + "\n\n";
                    break;
                case "GET /api/local/progress/test-fallback":
                case "GET /api/local/progress/test-raw":
                case "GET /api/local/progress/test-upload":
                    var fallback = uri.AbsolutePath.EndsWith("test-fallback");
                    var gate = fallback ? Second : uri.AbsolutePath.EndsWith("test-raw") ? First : Complete;
                    streams.Enqueue(token);
                    await gate.Task.WaitAsync(token);
                    var mode = fallback || uri.AbsolutePath.EndsWith("test-raw") ? "RAW" : "PROCESSED";
                    result = "data: " + JsonSerializer.Serialize(new
                    {
                        status = "done", message = "Pipeline finished.", result = new { processing_state = mode, fallback, fallback_reason = fallback ? "timeout" : null }
                    }) + "\n\n";
                    break;
                default:
                    InvalidRequest = true;
                    return new HttpResponseMessage(HttpStatusCode.NotFound);
            }
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(result) };
        }

        /// <summary>Формирует блок состояния подключения для снимка и ответа проверки mTLS.</summary>
        private object ConnectionPayload() => new
        {
            state = !LoggedIn ? "unknown" : Disconnected ? "unreachable" : "connected",
            checking = false,
            stale = false,
            reason = !LoggedIn ? "unauthenticated" : Disconnected ? "network_error" : "verified",
            last_success_at = "2026-12-12T10:00:00+00:00",
            last_attempt_at = "2026-12-12T10:00:00+00:00",
            next_check_in_seconds = 30.0,
            consecutive_failures = Disconnected ? 1 : 0
        };

        /// <summary>Формирует блок состояния продления сертификата для снимка и ответа проверки mTLS.</summary>
        private object RenewalPayload() => new
        {
            state = LoggedIn ? "not_due" : "idle",
            in_progress = false,
            last_attempt_at = (string?)null,
            last_success_at = (string?)null,
            next_check_in_seconds = 3600.0,
            consecutive_failures = 0,
            warning = (string?)null
        };

        /// <summary>Возвращает стандартный блок метрик ядра для тестовых ответов.</summary>
        private static object CorePayload() => new
        {
            checked_at = "2026-12-12T10:00:00+00:00",
            healthy = true,
            authorized_api = false,
            started_at = "2026-12-12T09:50:00+00:00",
            active_dialogs = 3,
            running = 1,
            queued = 0,
            processed = 22L,
            errors = 1L,
            average_ms = 34.5,
            subgraphs = new object[]
            {
                new { name = "rag", processed = 0L, errors = 0L, average_ms = (double?)null },
                new { name = "bank", processed = 12L, errors = 0L, average_ms = (double?)12.7 },
                new { name = "invest", processed = 0L, errors = 0L, average_ms = (double?)null },
                new { name = "digital", processed = 0L, errors = 0L, average_ms = (double?)null },
                new { name = "analytics", processed = 0L, errors = 0L, average_ms = (double?)null }
            }
        };

        /// <summary>Формирует ответ маршрута главной страницы без журналов событий.</summary>
        private static string HomeReportJson(string status)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            string? capturedAt = available ? "2026-12-12T10:00:00+00:00" : null;
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = capturedAt,
                core = CorePayload(),
                summary = new
                {
                    status = outcome,
                    stale = outcome == "stale",
                    captured_at = capturedAt,
                    snapshot_available = available,
                    core = CorePayload(),
                    services_running = available ? 2 : 0,
                    services_total = available ? 3 : 0,
                    services_faults = 0,
                    checks_ok = 1,
                    checks_violations = 1,
                    checks_total = 3,
                    certificates_valid = 0,
                    certificates_expiring = 1,
                    certificates_expired = 0,
                    certificates_total = 1,
                    enclave_active = available,
                    unexpected_tcp_connections = available ? 2 : 0
                },
                services = JsonSerializer.Deserialize<JsonElement>(ServicesJson(status)),
                resources = JsonSerializer.Deserialize<JsonElement>(ResourcesJson(status)),
                topology = JsonSerializer.Deserialize<JsonElement>(TopologyJson(status, false)),
                enclave = JsonSerializer.Deserialize<JsonElement>(EnclaveJson(status))
            });
        }

        /// <summary>Формирует ответ маршрута ресурсов с предвычисленными процентами и пиком трафика.</summary>
        private static string ResourcesJson(string status)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = available ? "2026-12-12T10:00:00+00:00" : null,
                available,
                host = available ? new
                {
                    cpu_percent = 12.0,
                    cpu_count = 4,
                    memory_used = 6442450944L,
                    memory_total = 8589934592L,
                    memory_percent = 75.0,
                    disk_used = 10737418240L,
                    disk_total = 42949672960L,
                    disk_percent = 25.0,
                    rx_bytes = 987654L,
                    tx_bytes = 123456L,
                    rx_bps = 12345.0,
                    tx_bps = 6123.0,
                    peak_rx_tx_bps = 12345.0,
                    uptime_seconds = 3600L
                } : null,
                history = available ? new object[]
                {
                    new
                    {
                        at = "2026-12-12T10:00:00+00:00",
                        cpu_percent = 12.0,
                        memory_used = 6442450944L,
                        memory_percent = 75.0,
                        rx_bps = 12345.0,
                        tx_bps = 6123.0
                    }
                } : Array.Empty<object>()
            });
        }

        /// <summary>Формирует ответ маршрута контейнеров с предвычисленными флагами неисправности.</summary>
        private static string ServicesJson(string status)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            var items = available ? new object[]
            {
                new
                {
                    service = "agent-runtime", container = "agent-runtime", state = "running", health = "healthy",
                    restarts = 0, networks = new[] { "agent_runtime_net" }, logs_available = true,
                    exit_code = (int?)null, fault = false, status_kind = "healthy"
                },
                new
                {
                    service = "gateway", container = "gateway-1", state = "running", health = "none",
                    restarts = 0, networks = new[] { "agent_runtime_net" }, logs_available = true,
                    exit_code = (int?)null, fault = false, status_kind = "neutral"
                },
                new
                {
                    service = "root-ca", container = "root-ca-service", state = "exited", health = "none",
                    restarts = 0, networks = Array.Empty<string>(), logs_available = false,
                    exit_code = (int?)0, fault = false, status_kind = "neutral"
                }
            } : Array.Empty<object>();
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = available ? "2026-12-12T10:00:00+00:00" : null,
                available,
                running_count = available ? 2 : 0,
                total_count = items.Length,
                fault_count = 0,
                items
            });
        }

        /// <summary>Формирует ответ маршрута журналов с серверной фильтрацией по службе и уровню.</summary>
        private static string LogsJson(string status, string query)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            string? serviceFilter = QueryValue(query, "service");
            string? levelFilter = QueryValue(query, "level");
            var allEvents = new[]
            {
                new
                {
                    at = "2026-12-12T10:00:00+00:00", service = "agent-runtime", level = "info",
                    category = "startup", message = "Runtime started"
                }
            };
            var matched = available
                ? allEvents.Where(e => (serviceFilter is null || e.service == serviceFilter)
                    && (levelFilter is null || e.level == levelFilter)).ToArray()
                : [];
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = available ? "2026-12-12T10:00:00+00:00" : null,
                available,
                service_filter = serviceFilter,
                level_filter = levelFilter,
                limit = 100,
                total_matched = matched.Length,
                available_services = available ? new[] { "agent-runtime", "gateway", "root-ca" } : Array.Empty<string>(),
                logs_unavailable_services = available ? new[] { "root-ca" } : Array.Empty<string>(),
                items = matched
            });
        }

        /// <summary>Извлекает значение параметра строки запроса для заглушки маршрута журналов.</summary>
        private static string? QueryValue(string query, string name)
        {
            foreach (var part in query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
            {
                var pair = part.Split('=', 2);
                if (pair.Length == 2 && pair[0] == name) return Uri.UnescapeDataString(pair[1]);
            }
            return null;
        }

        /// <summary>Формирует ответ маршрута проверок соединений и сертификатов.</summary>
        private static string ChecksJson(string status)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = available ? "2026-12-12T10:00:00+00:00" : null,
                certificates = new[]
                {
                    new { name = "Root CA", status = "expiring", expires_at = "2026-12-26T00:00:00+00:00" }
                },
                checks = new object[]
                {
                    new { name = "PostgreSQL · TLS (pg_stat_ssl)", status = "ok", latency_ms = (double?)2, checked_at = "2026-12-12T10:00:02+00:00", is_rag = false },
                    new { name = "Redis · TLS", status = "violation", latency_ms = (double?)null, checked_at = "2026-12-12T10:00:03+00:00", is_rag = false },
                    status == "stale"
                        ? new { name = "RAG", status = "ok", latency_ms = (double?)null, checked_at = (string?)"2026-12-12T10:01:50+00:00", is_rag = true }
                        : new { name = "RAG", status = "unavailable", latency_ms = (double?)null, checked_at = (string?)null, is_rag = true }
                }
            });
        }

        /// <summary>Формирует ответ маршрута изоляции ядра и последних событий agent-runtime.</summary>
        private static string EnclaveJson(string status)
        {
            bool available = status is not ("stale" or "unavailable");
            string outcome = available ? "ok" : status;
            return JsonSerializer.Serialize(new
            {
                status = outcome,
                stale = outcome == "stale",
                captured_at = available ? "2026-12-12T10:00:00+00:00" : null,
                available,
                active = available,
                isolation = available ? new
                {
                    mode = "gramine-direct",
                    read_only = true,
                    privileged = false,
                    no_new_privileges = true,
                    cap_drop_all = true,
                    seccomp = true,
                    manifest_verified = true,
                    manifest_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                    allowed_connections = new[] { "test-channel" }
                } : null,
                runtimes = available ? new object[]
                {
                    new
                    {
                        service = "agent-runtime", container = "agent-runtime", state = "running", health = "healthy",
                        restarts = 0, networks = new[] { "agent_runtime_net" }, logs_available = true,
                        exit_code = (int?)null, fault = false, status_kind = "healthy"
                    }
                } : Array.Empty<object>(),
                logs_available = available,
                events = available ? new object[]
                {
                    new
                    {
                        at = "2026-12-12T10:00:00+00:00", service = "agent-runtime", level = "info",
                        category = "startup", message = "Runtime started"
                    }
                } : Array.Empty<object>()
            });
        }

        /// <summary>Формирует готовую топологию сетей Docker и маршрутов по формату локального сервиса.</summary>
        private static string TopologyJson(string status, bool hideIngress)
        {
            if (status is "stale" or "unavailable")
                return JsonSerializer.Serialize(new
                {
                    available = false, status, stale = status == "stale", captured_at = (string?)null,
                    tcp_status = (string?)null, partial_tcp = false, unattributed_tcp = (int?)null,
                    catalog_available = false, has_observed_links = false, enclave_active = false,
                    zones = Array.Empty<object>(), routes = Array.Empty<object>()
                });

            string tcp = status switch { "unknown" => "unavailable", "partial" => "partial", _ => "ok" };
            if (status == "topology") return FullTopologyJson(hideIngress);

            var zones = new List<object>
            {
                new
                {
                    name = "agent_runtime_net", kind = "network", @internal = (bool?)true,
                    subnets = new[] { "172.18.0.0/16" },
                    nodes = new object[]
                    {
                        Node("agent_runtime_net", "agent-runtime", "agent-runtime", "running", "healthy"),
                        Node("agent_runtime_net", "gateway", "gateway-1", "running", "none")
                    }
                }
            };
            var routes = new List<object>();
            if (status is not ("empty" or "unknown"))
                routes.Add(Route("agent_runtime_net:agent-runtime", "agent_runtime_net:gateway-1",
                    "agent-runtime", "gateway", "agent-runtime", "gateway-1",
                    "agent_runtime_net", "agent_runtime_net", 443, 2, false, false, null, null, null, null, "observed_unexpected"));

            if (status == "new-network")
            {
                zones.Add(new
                {
                    name = "user_services_net", kind = "network", @internal = (bool?)true,
                    subnets = new[] { "172.25.0.0/16" },
                    nodes = new object[]
                    {
                        Node("user_services_net", "user-api", "user-api", "running", "healthy"),
                        Node("user_services_net", "user-db", "user-db", "running", "healthy")
                    }
                });
                routes.Add(Route("user_services_net:user-api", "user_services_net:user-db",
                    "user-api", "user-db", "user-api", "user-db",
                    "user_services_net", "user_services_net", 5432, 1, false, false, null, null, null, null, "observed_unexpected"));
            }

            zones.Add(new
            {
                name = (string?)null, kind = "isolated", @internal = (bool?)null,
                subnets = Array.Empty<string>(),
                nodes = new object[] { Node(null, "root-ca", "root-ca-service", "exited", "none", exitCode: 0) }
            });

            return JsonSerializer.Serialize(new
            {
                available = true, status = "ok", stale = false, captured_at = "2026-12-12T10:00:00+00:00",
                tcp_status = tcp, partial_tcp = tcp == "partial", unattributed_tcp = status == "unknown" ? (int?)null : 3,
                catalog_available = false, has_observed_links = routes.Count > 0, enclave_active = true,
                zones, routes,
                unexpected_links_count = status is "empty" or "unknown" ? 0 : status == "new-network" ? 3 : 2
            });
        }

        /// <summary>Собирает полную синтетическую топологию Compose и справочника связей docker-links.json.</summary>
        private static string FullTopologyJson(bool hideIngress)
        {
            var networks = new (string Name, bool Internal, string[] Subnets)[]
            {
                ("edge_net", false, ["10.90.10.0/24"]),
                ("admin_net", true, ["10.90.20.0/24"]),
                ("agent_runtime_net", true, ["10.90.40.0/24"]),
                ("connectors_net", true, ["10.90.60.0/24"]),
                ("rag_api_net", true, ["10.90.70.0/24"]),
                ("runtime_pg_net", true, ["10.90.50.0/24"]),
                ("data_net", true, ["172.19.0.0/16"]),
                ("vertex_net", false, ["172.21.0.0/16"]),
                ("pki_net", true, ["172.22.0.0/16"])
            };
            var services = new (string Service, string Container, string State, string Health, int? ExitCode, string[] Networks)[]
            {
                ("agent-runtime", "agent-runtime", "running", "healthy", null, ["agent_runtime_net", "runtime_pg_net"]),
                ("caddy-app", "caddy-app", "running", "healthy", null, ["edge_net", "admin_net"]),
                ("caddy-rag", "caddy-rag", "running", "healthy", null, ["agent_runtime_net", "connectors_net", "rag_api_net"]),
                ("app-server", "app-server", "running", "healthy", null, ["admin_net", "data_net", "vertex_net"]),
                ("vector-worker", "vector-worker", "running", "healthy", null, ["data_net", "vertex_net"]),
                ("rag-api", "rag-api", "running", "healthy", null, ["rag_api_net", "data_net", "vertex_net"]),
                ("rag-connector", "rag-connector", "running", "healthy", null, ["connectors_net"]),
                ("postgres-db", "financial-postgres", "running", "healthy", null, ["runtime_pg_net", "data_net"]),
                ("vertex-egress", "vertex-egress-1", "running", "none", null, ["agent_runtime_net", "vertex_net"]),
                ("redis", "redis-server", "running", "unhealthy", null, ["data_net"]),
                ("chromadb", "chromadb-server", "running", "healthy", null, ["data_net"]),
                ("admin-device-renewal", "admin-device-renewal", "running", "none", null, []),
                ("connector-api", "optional-connector", "exited", "none", 0, []),
                ("root-ca", "root-ca-service", "exited", "none", 0, [])
            };
            var zones = new List<object>();
            var runningNodes = new List<(string Id, string? Network, string Service, string Container)>();
            foreach (var net in networks)
            {
                var members = services.Where(s => s.Networks.Contains(net.Name)).OrderBy(s => s.Container, StringComparer.Ordinal).ToList();
                if (net.Name == "pki_net") members.Add(services.Single(s => s.Service == "root-ca"));
                var nodes = members.Select(s =>
                {
                    bool fault = s.Health == "unhealthy" || (s.State != "running" && !(s.Service == "root-ca" && s.State == "exited" && s.ExitCode == 0));
                    if (s.State == "running") runningNodes.Add(($"{net.Name}:{s.Container}", net.Name, s.Service, s.Container));
                    return Node(net.Name, s.Service, s.Container, s.State, s.Health, s.ExitCode, fault);
                }).ToArray();
                zones.Add(new { name = net.Name, kind = "network", @internal = (bool?)net.Internal, subnets = net.Subnets, nodes });
            }
            var isolated = services.Where(s => s.Networks.Length == 0 && s.Service != "root-ca").OrderBy(s => s.Container, StringComparer.Ordinal).ToArray();
            var isolatedNodes = isolated.Select(s =>
            {
                bool fault = s.State != "running";
                if (s.State == "running") runningNodes.Add(($"isolated:{s.Container}", null, s.Service, s.Container));
                return Node(null, s.Service, s.Container, s.State, s.Health, s.ExitCode, fault);
            }).ToArray();
            zones.Add(new { name = (string?)null, kind = "isolated", @internal = (bool?)null, subnets = Array.Empty<string>(), nodes = isolatedNodes });

            var routeMap = new Dictionary<(string From, string To, int? Port), object>();
            routeMap[("agent_runtime_net:agent-runtime", "agent_runtime_net:caddy-rag", 443)] =
                Route("agent_runtime_net:agent-runtime", "agent_runtime_net:caddy-rag",
                    "agent-runtime", "caddy-rag", "agent-runtime", "caddy-rag",
                    "agent_runtime_net", "agent_runtime_net", 443, 2, true, false, null, null, null, null, "observed_expected");

            var externalNodes = new Dictionary<(string Name, bool Ingress), object>();
            var entries = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "docker-links.json")))!.AsArray();
            foreach (var entry in entries)
            {
                string? boundary = (string?)entry?["boundary"];
                if (hideIngress && boundary == "ingress") continue;
                string from = (string)entry!["from"]!;
                string to = (string)entry["to"]!;
                string? net = (string?)entry["network"];
                int? port = (int?)entry["port"];
                string? protocol = (string?)entry["protocol"];
                string? ru = (string?)entry["ru"];
                string? en = (string?)entry["en"];
                if (boundary is "ingress" or "egress")
                {
                    bool ingress = boundary == "ingress";
                    string service = ingress ? to : from;
                    string outside = ingress ? from : to;
                    string extId = $"_outside:{(ingress ? "ingress" : "egress")}:{outside}";
                    foreach (var target in runningNodes.Where(n => n.Service == service && n.Network == net))
                    {
                        if (!externalNodes.ContainsKey((outside, ingress)))
                            externalNodes[(outside, ingress)] = Node("_outside", outside, outside, "", "none",
                                external: true, ingress: ingress, labelRu: (string?)entry["label_ru"], labelEn: (string?)entry["label_en"]);
                        var (fId, fSvc, fCnt, fNet, tId, tSvc, tCnt, tNet) = ingress
                            ? (extId, outside, outside, "_outside", target.Id, target.Service, target.Container, target.Network)
                            : (target.Id, target.Service, target.Container, target.Network, extId, outside, outside, "_outside");
                        routeMap[(fId, tId, port)] = Route(fId, tId, fSvc, tSvc, fCnt, tCnt, fNet, tNet, port, 0, true, true, protocol, ru, en, boundary, "documented_only");
                    }
                    continue;
                }
                var fromList = runningNodes.Where(n => n.Service == from && (port is null
                    ? (n.Service == "agent-runtime" ? n.Network == "agent_runtime_net" : n.Service == "app-server" ? n.Network == "admin_net" : n.Network is null)
                    : n.Network == net));
                var toList = runningNodes.Where(n => n.Service == to && n.Network == net);
                foreach (var orig in fromList)
                foreach (var dest in toList)
                {
                    int observed = orig.Id == "agent_runtime_net:agent-runtime" && dest.Id == "agent_runtime_net:caddy-rag" && port == 443 ? 2 : 0;
                    string tone = observed > 0 ? "observed_expected" : "documented_only";
                    routeMap[(orig.Id, dest.Id, port)] = Route(orig.Id, dest.Id, orig.Service, dest.Service, orig.Container, dest.Container,
                        orig.Network, dest.Network, port, observed, true, true, protocol, ru, en, null, tone);
                }
            }
            if (externalNodes.Count > 0)
                zones.Add(new { name = "_outside", kind = "outside", @internal = (bool?)null, subnets = Array.Empty<string>(), nodes = externalNodes.Values.ToArray() });

            return JsonSerializer.Serialize(new
            {
                available = true, status = "ok", stale = false, captured_at = "2026-12-12T10:00:00+00:00",
                tcp_status = "ok", partial_tcp = false, unattributed_tcp = 3,
                catalog_available = true, has_observed_links = true, enclave_active = true,
                zones, routes = routeMap.Values.ToArray(),
                unexpected_links_count = 0
            });
        }

        /// <summary>Создаёт DTO узла топологии для тестовой заглушки.</summary>
        private static object Node(string? network, string service, string container, string state, string health,
            int? exitCode = null, bool fault = false, bool external = false, bool ingress = false,
            string? labelRu = null, string? labelEn = null) => new
        {
            id = external ? $"_outside:{(ingress ? "ingress" : "egress")}:{container}"
                : network is null ? $"isolated:{container}" : $"{network}:{container}",
            network, service, container, state, health, restarts = 0, exit_code = exitCode,
            logs_available = false, fault, external, ingress, label_ru = labelRu, label_en = labelEn
        };

        /// <summary>Создаёт DTO маршрута топологии для тестовой заглушки.</summary>
        private static object Route(string fromId, string toId, string fromService, string toService,
            string fromContainer, string toContainer, string? fromNetwork, string? toNetwork, int? port,
            int observed, bool expected, bool documented, string? protocol, string? ru, string? en,
            string? boundary, string tone) => new
        {
            from_id = fromId, to_id = toId, from_service = fromService, to_service = toService,
            from_container = fromContainer, to_container = toContainer, from_network = fromNetwork,
            to_network = toNetwork, port, observed, expected, documented, protocol, ru, en, boundary, tone
        };
    }
}
