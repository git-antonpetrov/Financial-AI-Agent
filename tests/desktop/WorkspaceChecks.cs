using System.Diagnostics;
using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Styling;

namespace FinancialAdmin.Desktop;

/// <summary>Проверяет взаимодействие с реальными контролами в изолированном окне.</summary>
internal static class WorkspaceChecks
{
    /// <summary>Прогоняет ввод, выбор, прокрутку и обновления очереди в одном сеансе.</summary>
    internal static void Run()
    {
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            CheckInput(window, view);
            CheckData(window, view);
        }
        finally
        {
            window.Close();
        }
    }

    /// <summary>Проверяет маски, переход по Enter, отклонение неполного кода и очистку полей.</summary>
    private static void CheckInput(Window window, WorkspaceView view)
    {
        TextBox password = view.FindControl<TextBox>("Password")!;
        TextBox code = view.FindControl<TextBox>("Otp")!;
        view.FindControl<TextBox>("ServerUrl")!.Text = "https://example.invalid";
        int calls = 0;
        view.SignInAsync = (_, _, value, digits) =>
        {
            if (value.Length == 0 || digits.Length != 6) throw new InvalidOperationException("Missing input");
            calls++;
            return Task.FromResult(false);
        };
        if (password.PasswordChar == 0 || code.PasswordChar == 0 || !password.Focus())
            throw new InvalidOperationException("Password focus or masking");
        window.KeyTextInput(Guid.NewGuid().ToString());
        Enter(window);
        if (!code.IsFocused) throw new InvalidOperationException("OTP focus");
        window.KeyTextInput("123");
        Enter(window);
        if (calls != 0) throw new InvalidOperationException("Incomplete OTP accepted");
        window.KeyTextInput("456");
        Enter(window);
        if (calls != 1 || !string.IsNullOrEmpty(password.Text) || !string.IsNullOrEmpty(code.Text))
            throw new InvalidOperationException("Login attempt or cleanup");
    }

    /// <summary>Посылает нажатие и отпускание Enter в активный контрол.</summary>
    private static void Enter(Window window)
    {
        window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
        window.KeyReleaseQwerty(PhysicalKey.Enter, RawInputModifiers.None);
    }

    /// <summary>Измеряет разбор и раскладку синтетической выборки без сетевой задержки.</summary>
    private static void CheckData(Window window, WorkspaceView view)
    {
        const int size = 10_000;
        string text = string.Concat(Enumerable.Repeat("Проверка текста\n", 2_000));
        var links = Enumerable.Range(1, size).Select(i => new { document_id = "D", revision_id = i.ToString() }).ToArray();
        JsonElement data = JsonSerializer.SerializeToElement(Enumerable.Range(1, size).Select(id => new
        {
            id, agent_name = "main", document_name_ru = $"Документ {id}", document_name_en = $"Document {id}",
            status = "pending", justification_ru = id == 1 ? text : "Текст", justification_en = "Text",
            linked_revisions = id == 1 ? links.Cast<object?>().Append(null) : null
        }));
        var state = new ApplicationState("local", "session", 1, DateTimeOffset.UtcNow, true,
            null, null, null, null, null, null);
        view.UpdateState(state);
        CheckQueue(window, view, state);
        ListBox requests = view.FindControl<ListBox>("Requests")!;
        ListBox revisions = view.FindControl<ListBox>("Revisions")!;
        var reason = view.FindControl<SelectableTextBlock>("Reason")!;
        var timer = Stopwatch.StartNew();
        view.UpdateRequests(data);
        requests.SelectedIndex = 0;
        requests.SelectedItems!.Add(requests.Items[size - 1]);
        window.UpdateLayout();
        timer.Stop();
        int rows = requests.GetRealizedContainers().Count();
        int items = revisions.GetRealizedContainers().Count();
        if (requests.ItemCount != size || revisions.ItemCount != size || reason.Text != text
            || rows is < 1 or > 100 || items is < 1 or > 100)
            throw new InvalidOperationException($"Virtualization or details failed ({rows}, {items})");
        Console.WriteLine($"Requests + revisions ({size} each), realized {rows}/{items}, layout {timer.ElapsedMilliseconds} ms");
        revisions.ScrollIntoView(size - 1);
        window.UpdateLayout();
        if (revisions.ContainerFromIndex(size - 1) is null) throw new InvalidOperationException("Revision scroll");
        timer.Restart();
        for (int i = 1; i <= 1000; i++)
        {
            view.UpdateState(state with { Sequence = i + 1, Jobs = [new("job", i % 2 == 0 ? "done" : "pending")] });
            if (view.FindControl<ProgressBar>("Progress")!.Value != 1 - i % 2)
                throw new InvalidOperationException("Job progress");
        }
        Console.WriteLine($"1000 state updates {timer.ElapsedMilliseconds} ms");
        window.RequestedThemeVariant = ThemeVariant.Dark;
        window.Width = 700;
        view.SetLanguage(true);
        view.UpdateRequests(data);
        window.UpdateLayout();
        if (reason.Text != "Text" || requests.SelectedItems.Count != 2)
            throw new InvalidOperationException($"Selection lost on refresh: {requests.SelectedItems.Count}, length={reason.Text?.Length}");
        CheckQueue(window, view, state);
        foreach (string bad in new[] { "[null]", """[{"id":1},{"id":1}]""" })
        {
            try
            {
                view.UpdateRequests(JsonSerializer.Deserialize<JsonElement>(bad));
                throw new InvalidOperationException("Invalid requests accepted");
            }
            catch (JsonException) { }
            if (requests.ItemCount != size) throw new InvalidOperationException("Partial update");
        }
        view.ClearRequests();
        if (requests.ItemCount != 0 || requests.SelectedItems.Count != 0 || !string.IsNullOrEmpty(reason.Text)
            || view.FindControl<Button>("Save")!.IsEnabled)
            throw new InvalidOperationException("Stale request after access loss");
        view.UpdateRequests(data);
        requests.SelectedIndex = 0;
        view.UpdateState(state with { Authenticated = false });
        if (requests.ItemCount != 0 || revisions.ItemCount != 0 || !string.IsNullOrEmpty(reason.Text))
            throw new InvalidOperationException("Stale session data");
    }

    /// <summary>Проверяет сводный индикатор на выборке того же размера, что и в исходном замере WPF.</summary>
    private static void CheckQueue(Window window, WorkspaceView view, ApplicationState state)
    {
        var jobs = Enumerable.Range(0, 100)
            .Select(i => new ApplicationState.Job(i.ToString(), i < 2 ? "processing" : "pending")).ToArray();
        var timer = Stopwatch.StartNew();
        view.UpdateState(state with { Jobs = jobs });
        window.UpdateLayout();
        timer.Stop();
        ProgressBar progress = view.FindControl<ProgressBar>("Progress")!;
        if (progress.Maximum != 100 || progress.Value != 0)
            throw new InvalidOperationException("Unexpected queue summary");
        Console.WriteLine($"Queue summary (2 active + 98 pending) {timer.Elapsed.TotalMilliseconds:F2} ms");
    }
}
