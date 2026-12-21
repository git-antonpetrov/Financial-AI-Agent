using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Input;
using Avalonia.Styling;
using Xunit;

namespace FinancialAdmin.Desktop.Tests;

/// <summary>Проверяет рабочую область: ввод учётных данных, сводку очереди, виртуализацию 10 000 записей и 1000 обновлений.</summary>
public sealed class WorkspaceTests
{
    /// <summary>Формирует синтетический набор из 10 000 заявок и 10 000 связанных редакций для проверки виртуализации.</summary>
    private static (JsonElement Data, string LongReason) CreateLargeRequestsPayload(int size = 10_000)
    {
        string text = string.Concat(Enumerable.Repeat("Проверка текста\n", 2_000));
        var links = Enumerable.Range(1, size).Select(i => new { document_id = "D", revision_id = i.ToString() }).ToArray();
        JsonElement data = JsonSerializer.SerializeToElement(Enumerable.Range(1, size).Select(id => new
        {
            id,
            agent_name = "main",
            document_name_ru = $"Документ {id}",
            document_name_en = $"Document {id}",
            status = "pending",
            justification_ru = id == 1 ? text : "Текст",
            justification_en = "Text",
            linked_revisions = id == 1 ? links.Cast<object?>().Append(null) : null
        }));
        return (data, text);
    }

    /// <summary>Создаёт базовое состояние аутентифицированной сессии.</summary>
    private static ApplicationState CreateState(bool authenticated = true) =>
        new("local", "session", 1, DateTimeOffset.UtcNow, authenticated, null, null, null, null, null, null);

    /// <summary>Посылает нажатие и отпускание клавиши Enter в активный элемент окна.</summary>
    private static void PressEnter(Window window)
    {
        window.KeyPressQwerty(PhysicalKey.Enter, RawInputModifiers.None);
        window.KeyReleaseQwerty(PhysicalKey.Enter, RawInputModifiers.None);
    }

    [Fact]
    /// <summary>Проверяет маскирование пароля и OTP, переход по Enter, отклонение неполного кода и очистку полей.</summary>
    public void PasswordAndOtpInputMaskingFocusAndCleanup() => AvaloniaHeadlessFixture.Run(() =>
    {
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            TextBox password = view.FindControl<TextBox>("Password")!;
            TextBox code = view.FindControl<TextBox>("Otp")!;
            view.FindControl<TextBox>("ServerUrl")!.Text = "https://example.invalid";
            int calls = 0;
            view.SignInAsync = (_, _, value, digits) =>
            {
                Assert.NotEmpty(value);
                Assert.Equal(6, digits.Length);
                calls++;
                return Task.FromResult(false);
            };

            Assert.NotEqual(0, password.PasswordChar);
            Assert.NotEqual(0, code.PasswordChar);
            Assert.True(password.Focus());

            window.KeyTextInput(Guid.NewGuid().ToString());
            PressEnter(window);
            Assert.True(code.IsFocused);

            window.KeyTextInput("123");
            PressEnter(window);
            Assert.Equal(0, calls);

            window.KeyTextInput("456");
            PressEnter(window);
            Assert.Equal(1, calls);
            Assert.True(string.IsNullOrEmpty(password.Text));
            Assert.True(string.IsNullOrEmpty(code.Text));
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Отображает сводку очереди на 100 заданиях (2 активных и 98 ожидающих).</summary>
    public void QueueSummaryDisplaysHundredJobs() => AvaloniaHeadlessFixture.Run(() =>
    {
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            ApplicationState state = CreateState();
            var jobs = Enumerable.Range(0, 100)
                .Select(i => new ApplicationState.Job(i.ToString(), i < 2 ? "processing" : "pending"))
                .ToArray();
            view.UpdateState(state with { Jobs = jobs });
            window.UpdateLayout();

            ProgressBar progress = view.FindControl<ProgressBar>("Progress")!;
            Assert.Equal(100, progress.Maximum);
            Assert.Equal(0, progress.Value);
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Виртуализирует 10 000 заявок и 10 000 редакций и поддерживает прокрутку к последнему элементу.</summary>
    public void TenThousandRecordsUseVirtualizationAndScroll() => AvaloniaHeadlessFixture.Run(() =>
    {
        const int size = 10_000;
        var (data, longReason) = CreateLargeRequestsPayload(size);
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            view.UpdateState(CreateState());
            ListBox requests = view.FindControl<ListBox>("Requests")!;
            ListBox revisions = view.FindControl<ListBox>("Revisions")!;
            SelectableTextBlock reason = view.FindControl<SelectableTextBlock>("Reason")!;

            view.UpdateRequests(data);
            requests.SelectedIndex = 0;
            requests.SelectedItems!.Add(requests.Items[size - 1]);
            window.UpdateLayout();

            int realizedRows = requests.GetRealizedContainers().Count();
            int realizedRevisions = revisions.GetRealizedContainers().Count();
            Assert.Equal(size, requests.ItemCount);
            Assert.Equal(size, revisions.ItemCount);
            Assert.Equal(longReason, reason.Text);
            Assert.InRange(realizedRows, 1, 100);
            Assert.InRange(realizedRevisions, 1, 100);

            revisions.ScrollIntoView(size - 1);
            window.UpdateLayout();
            Assert.NotNull(revisions.ContainerFromIndex(size - 1));
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Выдерживает 1000 фоновых обновлений состояния без потери пользовательского ввода и выделения.</summary>
    public void ThousandStateUpdatesPreserveSelectionAndUserInput() => AvaloniaHeadlessFixture.Run(() =>
    {
        const int size = 200;
        var (data, _) = CreateLargeRequestsPayload(size);
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            ApplicationState state = CreateState();
            view.UpdateState(state);
            view.UpdateRequests(data);

            TextBox serverUrl = view.FindControl<TextBox>("ServerUrl")!;
            serverUrl.Text = "https://draft.example.invalid";
            ListBox requests = view.FindControl<ListBox>("Requests")!;
            SelectableTextBlock reason = view.FindControl<SelectableTextBlock>("Reason")!;
            requests.SelectedIndex = 0;
            requests.SelectedItems!.Add(requests.Items[size - 1]);
            window.UpdateLayout();

            ProgressBar progress = view.FindControl<ProgressBar>("Progress")!;
            for (int i = 1; i <= 1000; i++)
            {
                view.UpdateState(state with { Sequence = i + 1, Jobs = [new("job", i % 2 == 0 ? "done" : "pending")] });
                Assert.Equal(1 - i % 2, progress.Value);
            }

            Assert.Equal("https://draft.example.invalid", serverUrl.Text);

            window.RequestedThemeVariant = ThemeVariant.Dark;
            window.Width = 700;
            view.SetLanguage(true);
            view.UpdateRequests(data);
            window.UpdateLayout();

            Assert.Equal("Text", reason.Text);
            Assert.Equal(2, requests.SelectedItems.Count);
            Assert.Equal("https://draft.example.invalid", serverUrl.Text);
        }
        finally
        {
            window.Close();
        }
    });

    [Fact]
    /// <summary>Отклоняет некорректные списки заявок без частичного обновления и очищает данные при потере сеанса.</summary>
    public void InvalidRequestsRejectedAndSessionLossClearsData() => AvaloniaHeadlessFixture.Run(() =>
    {
        const int size = 25;
        var (data, _) = CreateLargeRequestsPayload(size);
        var view = new WorkspaceView();
        var window = new Window { Content = view, Width = 960, Height = 600 };
        window.Show();
        try
        {
            ApplicationState state = CreateState();
            view.UpdateState(state);
            view.UpdateRequests(data);

            ListBox requests = view.FindControl<ListBox>("Requests")!;
            ListBox revisions = view.FindControl<ListBox>("Revisions")!;
            SelectableTextBlock reason = view.FindControl<SelectableTextBlock>("Reason")!;

            foreach (string bad in new[] { "[null]", """[{"id":1},{"id":1}]""" })
            {
                Assert.Throws<JsonException>(() => view.UpdateRequests(JsonSerializer.Deserialize<JsonElement>(bad)));
                Assert.Equal(size, requests.ItemCount);
            }

            requests.SelectedIndex = 0;
            view.ClearRequests();
            Assert.Equal(0, requests.ItemCount);
            Assert.Empty(requests.SelectedItems!);
            Assert.True(string.IsNullOrEmpty(reason.Text));
            Assert.False(view.FindControl<Button>("Save")!.IsEnabled);

            view.UpdateRequests(data);
            requests.SelectedIndex = 0;
            view.UpdateState(state with { Authenticated = false });
            Assert.Equal(0, requests.ItemCount);
            Assert.Equal(0, revisions.ItemCount);
            Assert.True(string.IsNullOrEmpty(reason.Text));
        }
        finally
        {
            window.Close();
        }
    });
}
