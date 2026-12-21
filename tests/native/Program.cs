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
            if (stub.InvalidRequest) throw new InvalidOperationException("Unexpected IPC request");
            Console.WriteLine("WPF and IPC checks passed.");
            return 0;
        }
        finally { if (window.IsLoaded) window.Close(); }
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
        Capture(window, output, "login");
        if (Descendants(window).OfType<TextBox>().Any(field => field.IsVisible && field.Text.Length > 0))
            throw new InvalidOperationException("Unexpected sign-in defaults");
        Click(window, "EN");
        Click(window, "RU");
        var password = Descendants(window).OfType<PasswordBox>().Single();
        password.Password = "example";
        Click(window, "Подключиться");
        if (!stub.LoggedIn || !stub.Renewed) throw new InvalidOperationException("Login or renewal failed");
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
        Expect(window, "Группа действует только в локальной очереди и не влияет на выбор коллекции RAG. Основание не передаётся в серверный журнал.");
        Capture(window, output, "documents");
        TestQueue(window, stub, output);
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
            ("legacy", "Нет данных мониторинга"),
            ("stopped", "Нет данных мониторинга")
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
        Click(window, "Карточка");
        Expect(window, "Показана только часть документа. Чтобы получить полный файл, нажми «Сохранить оригинал».");
        if (!Descendants(window).OfType<Expander>().Any(e => e.Header as string == "Замечания"))
            throw new InvalidOperationException("Missing document details");
        Click(window, "Повторить обработку");
        Expect(window, "Принято в очередь. Обнови карточку для проверки.");
        Click(window, "Переиндексировать");
        Expect(window, "Принято в очередь. Обнови карточку для проверки.");
        Click(window, "История RAG");
        Expect(window, "Основание   Изменение регламента");
        Capture(window, output, "history");
        window.Width = original;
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
        public bool LoggedIn { get; private set; }
        public bool Renewed { get; private set; }
        public bool InvalidRequest { get; private set; }
        public bool Disconnected { get; set; }
        public TaskCompletionSource? RequestsReady { get; set; }
        public HttpStatusCode? RequestError { get; set; }
        public bool LongRequest { get; set; }
        public string ReportState { get; set; } = "ok";
        public bool HideIngressFromCatalog { get; set; }
        public bool NewUpload { get; private set; }
        public bool CheckRecovery { get; set; }
        private readonly TaskCompletionSource cancelledJob = new();
        public int UploadCount { get; private set; }
        public bool Configured { get; private set; }
        public bool Installed { get; private set; }
        public TaskCompletionSource Download { get; } = new();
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
                        limits = new { local = Rule(localLimit), transfer = Rule(transferLimit, max: 8) },
                        model = Configured ? "qwen2.5-7b" : "qwen3-1.7b", limit = localLimit,
                        recommended_location = "server", recommended_model = "qwen3-1.7b",
                        summary = "Тест", message = "", benchmark = "",
                        models = new[] { "qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b" }.Select(id =>
                            new { id, name = id, size = 5000000000L, installed = Installed && id == "qwen2.5-7b",
                                available = true, provider = "huggingface" })
                    });
                    break;
                case "GET /ipc/state":
                    result = JsonSerializer.Serialize(new
                    {
                        instance_id = "test", session_id = LoggedIn ? "in" : "out", sequence = 1,
                        updated_at = DateTimeOffset.UtcNow, authenticated = LoggedIn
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
                case "POST /api/local/security/enrollment/renew":
                    Renewed = LoggedIn;
                    result = """{"status":"not_due"}""";
                    break;
                case "GET /api/local/auth/mtls/status?probe=true":
                    result = Disconnected
                        ? """{"authenticated":true,"connected":false,"certificate_verified":null}"""
                        : """{"authenticated":true,"connected":true,"certificate_verified":true}""";
                    break;
                case "GET /api/local/monitoring":
                    if (ReportState == "forbidden") return new HttpResponseMessage(HttpStatusCode.Forbidden);
                    result = ReportJson(ReportState, HideIngressFromCatalog);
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
                case "GET /api/local/documents/registry?limit=20&offset=0":
                case "GET /api/local/documents/registry/12345678-1234-1234-1234-123456789abc":
                    var revision = new
                    {
                        revision_id = "12345678-1234-1234-1234-123456789abc", filename = "Договор.pdf",
                        stage = "publication", publication = "published", legal_status = "applicable",
                        text = "Договор", truncated = true, issues = new[] { "Проверить" }
                    };
                    result = uri.Query == "" ? JsonSerializer.Serialize(revision)
                        : JsonSerializer.Serialize(new { total = 1, items = new[] { revision } });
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
                    if (multipart.Count() != 2 || !encoded.Contains("\r\n\r\nbank\r\n")
                        || !encoded.Contains(".pdf\"\r\n") || !encoded.Contains("\r\n\r\nsample\r\n")
                        || encoded.Contains("=?") || !encoded.Any(c => c is >= 'А' and <= 'я')) InvalidRequest = true;
                    result = CheckRecovery ? """{"job_id":"test-cancel"}""" : uploadIndex switch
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

        /// <summary>Формирует синтетический Compose-проект с несколькими интерфейсами и Unix-сокетом.</summary>
        private static string TopologySnapshot(string payload)
        {
            var sample = System.Text.Json.Nodes.JsonNode.Parse(payload)!;
            sample["networks"] = System.Text.Json.Nodes.JsonNode.Parse("""
                [{"name":"edge_net","internal":false,"subnets":["10.90.10.0/24"]},
                 {"name":"admin_net","internal":true,"subnets":["10.90.20.0/24"]},
                 {"name":"agent_runtime_net","internal":true,"subnets":["10.90.40.0/24"]},
                 {"name":"connectors_net","internal":true,"subnets":["10.90.60.0/24"]},
                 {"name":"rag_api_net","internal":true,"subnets":["10.90.70.0/24"]},
                 {"name":"runtime_pg_net","internal":true,"subnets":["10.90.50.0/24"]},
                 {"name":"data_net","internal":true,"subnets":["172.19.0.0/16"]},
                 {"name":"vertex_net","internal":false,"subnets":["172.21.0.0/16"]},
                 {"name":"pki_net","internal":true,"subnets":["172.22.0.0/16"]}]
                """);
            sample["services"] = System.Text.Json.Nodes.JsonNode.Parse("""
                [{"service":"agent-runtime","container":"agent-runtime","state":"running","health":"healthy",
                  "networks":["agent_runtime_net","runtime_pg_net"]},
                 {"service":"caddy-app","container":"caddy-app","state":"running","health":"healthy",
                  "networks":["edge_net","admin_net"]},
                 {"service":"caddy-rag","container":"caddy-rag","state":"running","health":"healthy",
                  "networks":["agent_runtime_net","connectors_net","rag_api_net"]},
                 {"service":"app-server","container":"app-server","state":"running","health":"healthy",
                  "networks":["admin_net","data_net","vertex_net"]},
                 {"service":"vector-worker","container":"vector-worker","state":"running","health":"healthy",
                  "networks":["data_net","vertex_net"]},
                 {"service":"rag-api","container":"rag-api","state":"running","health":"healthy",
                  "networks":["rag_api_net","data_net","vertex_net"]},
                 {"service":"rag-connector","container":"rag-connector","state":"running","health":"healthy",
                  "networks":["connectors_net"]},
                 {"service":"postgres-db","container":"financial-postgres","state":"running","health":"healthy",
                  "networks":["runtime_pg_net","data_net"]},
                 {"service":"vertex-egress","container":"vertex-egress-1","state":"running","health":"none",
                  "networks":["agent_runtime_net","vertex_net"]},
                 {"service":"redis","container":"redis-server","state":"running","health":"unhealthy","networks":["data_net"]},
                 {"service":"chromadb","container":"chromadb-server","state":"running","health":"healthy","networks":["data_net"]},
                 {"service":"admin-device-renewal","container":"admin-device-renewal","state":"running","health":"none","networks":[]},
                 {"service":"connector-api","container":"optional-connector","state":"exited","exit_code":0,"health":"none","networks":[]},
                 {"service":"root-ca","container":"root-ca-service","state":"exited","exit_code":0,"health":"none","networks":[]}]
                """);
            foreach (var service in sample["services"]!.AsArray())
            {
                service!["restarts"] = 0;
                service["logs_available"] = false;
            }
            sample["links"] = System.Text.Json.Nodes.JsonNode.Parse("""
                [{"source":"agent-runtime","target":"caddy-rag","port":443,"connections":2,"expected":true,
                  "source_container":"agent-runtime","target_container":"caddy-rag",
                  "source_network":"agent_runtime_net","target_network":"agent_runtime_net"}]
                """);
            return sample.ToJsonString();
        }

        /// <summary>Добавляет неизвестную клиенту подсеть, два контейнера и одно наблюдаемое соединение.</summary>
        private static string NewNetworkSnapshot(string payload)
        {
            var sample = System.Text.Json.Nodes.JsonNode.Parse(payload)!;
            sample["networks"]!.AsArray().Add(System.Text.Json.Nodes.JsonNode.Parse("""
                {"name":"user_services_net","internal":true,"subnets":["172.25.0.0/16"]}
                """));
            foreach (string service in new[] { "user-api", "user-db" })
                sample["services"]!.AsArray().Add(System.Text.Json.Nodes.JsonNode.Parse($$"""
                    {"service":"{{service}}","container":"{{service}}","state":"running","health":"healthy",
                     "networks":["user_services_net"],"restarts":0,"logs_available":false}
                    """));
            sample["links"]!.AsArray().Add(System.Text.Json.Nodes.JsonNode.Parse("""
                {"source":"user-api","target":"user-db","port":5432,"connections":1,"expected":false,
                 "source_container":"user-api","target_container":"user-db",
                 "source_network":"user_services_net","target_network":"user_services_net"}
                """));
            return sample.ToJsonString();
        }

        /// <summary>Формирует тестовые наблюдения v2 и случаи, в которых показ связей запрещён.</summary>
        private static string ReportJson(string status, bool hideIngress)
        {
            string tcp = status switch { "unknown" => "unavailable", "partial" => "partial", _ => "ok" };
            string links = status is "empty" or "unknown" ? "[]" :
                """[{"source":"agent-runtime","target":"gateway","port":443,"connections":2,"expected":false,"source_container":"agent-runtime","target_container":"gateway-1","source_network":"agent_runtime_net","target_network":"agent_runtime_net"}]""";
            string catalog = "null";
            if (status == "topology")
            {
                var entries = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "docker-links.json")))!.AsArray();
                if (hideIngress)
                    entries.Remove(entries.Single(edge => (string?)edge?["boundary"] == "ingress"));
                catalog = entries.ToJsonString();
            }
            var sample = $$"""
                {"version":{{(status == "legacy" ? 1 : 2)}},"captured_at":"2026-12-12T10:00:00Z",
                "host":{"cpu_percent":12,"cpu_count":4,"memory_used":6442450944,"memory_total":8589934592,
                "disk_used":10737418240,"disk_total":42949672960,"rx_bytes":987654,"tx_bytes":123456,
                "rx_bps":12345,"tx_bps":6123,"uptime_seconds":3600},
                "services":[{"service":"agent-runtime","container":"agent-runtime","state":"running","health":"healthy",
                "restarts":0,"networks":["agent_runtime_net"],"logs_available":true},
                {"service":"gateway","container":"gateway-1","state":"{{(status == "stopped" ? "exited" : "running")}}",
                "health":"none","restarts":0,"networks":["agent_runtime_net"],"logs_available":true},
                {"service":"root-ca","container":"root-ca-service","state":"exited","exit_code":0,"health":"none",
                "restarts":0,"networks":[],"logs_available":false}],
                "networks":[{"name":"agent_runtime_net","internal":true,"subnets":["172.18.0.0/16"]}],
                "tcp_status":"{{tcp}}","unattributed_tcp":{{(status == "unknown" ? "null" : "3")}},"links":{{links}},
                "events":[{"service":"agent-runtime","at":"2026-12-12T10:00:00Z","level":"info","category":"startup","message":"Runtime started"}],
                "enclave":{"mode":"gramine-direct","read_only":true,"privileged":false,"no_new_privileges":true,
                "manifest_verified":true,"manifest_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","allowed_connections":["test-channel"],"cap_drop_all":true,"seccomp":true},
                "history":[{"at":"2026-12-12T10:00:00Z","rx_bps":12345,"tx_bps":6123,"cpu_percent":12,"memory_used":6442450944}]}
                """;
            if (status == "topology") sample = TopologySnapshot(sample);
            if (status == "new-network") sample = NewNetworkSnapshot(sample);
            string outcome = status is "stale" or "unavailable" ? status : "ok";
            string rag = status == "stale"
                ? """{"name":"RAG","status":"ok","latency_ms":null,"checked_at":"2026-12-12T10:01:50Z"}"""
                : """{"name":"RAG","status":"unavailable","latency_ms":null,"checked_at":null}""";
            return $$"""
                {"status":"{{outcome}}","snapshot":{{(outcome == "ok" ? sample : "null")}},"network_catalog":{{catalog}},
                "core":{"checked_at":"2026-12-12T10:00:00Z","healthy":true,"authorized_api":false,"started_at":"2026-12-12T09:50:00Z",
                "active_dialogs":3,"running":1,"queued":0,"processed":22,"errors":1,"average_ms":34.5,
                "subgraphs":[{"name":"rag","processed":0,"errors":0,"average_ms":null},
                {"name":"bank","processed":12,"errors":0,"average_ms":12.7},
                {"name":"invest","processed":0,"errors":0,"average_ms":null},
                {"name":"digital","processed":0,"errors":0,"average_ms":null},
                {"name":"analytics","processed":0,"errors":0,"average_ms":null}]},
                "certificates":[{"name":"Root CA","status":"expiring","expires_at":"2026-12-26T00:00:00Z"}],
                "checks":[{"name":"PostgreSQL · TLS (pg_stat_ssl)","status":"ok","latency_ms":2,"checked_at":"2026-12-12T10:00:02Z"},
                {"name":"Redis · TLS","status":"violation","latency_ms":null,"checked_at":"2026-12-12T10:00:03Z"},{{rag}}]}
                """;
        }
    }
}
