using System.Diagnostics;
using System.IO;
using System.Net;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using FinancialAdmin;

/// <summary>Снимает эталоны интерфейса из реального дерева WPF с локальной заглушкой IPC.</summary>
internal static partial class Program
{
    /// <summary>Загружает тему приложения без автоматического открытия окна с настоящим sidecar.</summary>
    private static Application CreateApplication()
    {
        using var source = typeof(Program).Assembly.GetManifestResourceStream("Theme.xaml")
            ?? throw new InvalidOperationException("Missing application theme");
        var root = System.Xml.Linq.XElement.Load(source);
        var resources = root.Element(root.Name.Namespace + "Application.Resources")!;
        resources.Name = root.Name.Namespace + "ResourceDictionary";
        var theme = (ResourceDictionary)System.Windows.Markup.XamlReader.Parse(resources.ToString());
        return new Application { Resources = theme };
    }

    /// <summary>Измеряет запуск окна, переход на карту и очередь. Сохраняет PNG для одного языка.</summary>
    private static int RunBaseline(MainWindow window, ApiStub stub, string language, string output, Stopwatch timer)
    {
        if (language is not ("ru" or "en")) throw new ArgumentException("Expected ru or en", nameof(language));
        bool english = language == "en";
        string T(string ru, string en) => english ? en : ru;
        void Save(string name) => Capture(window, Path.Combine(output, language), name);

        Pump(window);
        timer.Stop();
        Expect(window, "Рекомендуется — На сервере");
        using var process = Process.GetCurrentProcess();
        Console.WriteLine($"Runtime {Environment.Version}, {Environment.OSVersion}, DPI {VisualTreeHelper.GetDpi(window).PixelsPerInchX}");
        Console.WriteLine($"Startup {timer.ElapsedMilliseconds} ms, idle working set {process.WorkingSet64 / 1048576d:F1} MiB");
        if (!english) Save("setup");
        TestWorkstation(window, stub);
        if (english) Click(window, "EN");
        Save("login");
        Descendants(window).OfType<PasswordBox>().Single().Password = "example";
        Click(window, T("Подключиться", "Connect"));
        Expect(window, T("Активные диалоги", "Active dialogs"));
        if (!stub.LoggedIn) throw new InvalidOperationException("Login failed");
        Save("home");

        timer.Restart();
        Click(window, T("Сети и связи", "Network map"));
        timer.Stop();
        Expect(window, "gateway-1");
        Console.WriteLine($"Map {timer.ElapsedMilliseconds} ms");
        Save("network");
        foreach (var (ru, en, name) in new[]
        {
            ("Ресурсы", "Resources", "resources"),
            ("Контейнеры", "Containers", "containers"),
            ("Логи контейнеров", "Container logs", "logs"),
            ("Проверки", "Checks", "checks"),
            ("Анклав", "Enclave", "enclave"),
            ("База знаний", "Knowledge base", "catalog"),
            ("Журнал аудита", "Audit trail", "audit"),
            ("Настройки", "Settings", "settings"),
            ("Загрузка в RAG", "Load to RAG", "documents")
        })
        {
            Click(window, T(ru, en));
            Save(name);
        }

        string refresh = T("Обновить", "Refresh");
        Click(window, T("Домой", "Home"));
        stub.Disconnected = true;
        Click(window, refresh);
        Expect(window, T("●  Нет подключения", "●  Disconnected"));
        Save("offline");
        stub.Disconnected = false;
        Click(window, refresh);
        Expect(window, T("●  Подключено", "●  Connected"));
        Save("reconnected");

        stub.RequestsReady = new();
        Click(window, T("Заявки RAG", "RAG requests"));
        if (!Descendants(window).OfType<Button>().Any(b => b.Content as string == refresh && !b.IsEnabled))
            throw new InvalidOperationException("Refresh active while loading");
        Save("loading");
        stub.RequestsReady.SetResult();
        timer.Restart();
        while (!Descendants(window).OfType<Button>().Any(b => b.Content as string == refresh && b.IsEnabled))
        {
            if (timer.Elapsed > TimeSpan.FromSeconds(5)) throw new TimeoutException("Request did not finish");
            Pump(window);
        }
        Pump(window);
        Expect(window, T("В этой выборке нет ожидающих заявок", "No pending requests in this selection"));
        Save("empty");
        stub.RequestsReady = null;
        stub.RequestError = HttpStatusCode.Forbidden;
        Click(window, refresh);
        Expect(window, T("Недостаточно прав для просмотра раздела", "Access denied for this section"));
        Save("forbidden");
        stub.RequestError = HttpStatusCode.ServiceUnavailable;
        Click(window, refresh);
        Expect(window, T("Не удалось получить заявки (HTTP 503)", "Could not load requests (HTTP 503)"));
        Save("error");
        stub.RequestError = null;
        Click(window, refresh);
        Expect(window, T("Выбрано 0", "Selected 0"));
        Save("requests");
        window.Width = window.MinWidth;
        window.Height = window.MinHeight;
        Pump(window);
        Save("small");
        window.Width = 1220;
        window.Height = 790;
        var content = (FrameworkElement)window.Content;
        foreach (double scale in new[] { 1.25, 1.5, 2.0 })
        {
            content.LayoutTransform = new ScaleTransform(scale, scale);
            Pump(window);
            Save($"scale-{scale * 100:0}");
        }
        content.ClearValue(FrameworkElement.LayoutTransformProperty);
        Pump(window);
        MeasureQueue(window, stub, timer, english);
        if (stub.InvalidRequest) throw new InvalidOperationException("Unexpected IPC request");
        return 0;
    }

    /// <summary>Проверяет передачу всей пачки локальному приёмнику и отмену подписок при выходе.</summary>
    private static void MeasureQueue(MainWindow window, ApiStub stub, Stopwatch timer, bool english)
    {
        const int count = 100;
        var directory = Directory.CreateTempSubdirectory();
        string path = Path.Combine(directory.FullName, "Договор.pdf");
        try
        {
            File.WriteAllText(path, "sample");
            timer.Restart();
            window.QueueFiles(Enumerable.Repeat((path, "bank"), count));
            Pump(window);
            timer.Stop();
            int pending = Descendants(window).OfType<TextBlock>().Count(t => t.Text == (english ? "Pending" : "В ожидании"));
            Console.WriteLine($"Queue {timer.ElapsedMilliseconds} ms, started {stub.UploadCount}, pending {pending}");
            if (stub.UploadCount != count || pending != count) throw new InvalidOperationException("Unexpected queue state");
            timer.Restart();
            while (stub.StreamsStarted < count)
            {
                if (timer.Elapsed > TimeSpan.FromSeconds(5)) throw new TimeoutException("Streams did not start");
                Pump(window);
            }
            Click(window, english ? "Sign out" : "Выйти");
            if (stub.Cancelled != count || stub.UploadCount != count) throw new InvalidOperationException($"Cancelled {stub.Cancelled}, started {stub.UploadCount}");
        }
        finally
        {
            File.Delete(path);
            directory.Delete();
        }
    }
}
