using System.IO;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Обрабатывает одиночные и групповые решения по заявкам на документы.</summary>
public sealed partial class MainWindow
{
    /// <summary>Хранит исходные локализованные поля заявки и имя агента для очереди RAG.</summary>
    private sealed record AgentRequest(long Id, string AgentName, string DocumentNameRu,
        string DocumentNameEn, string JustificationRu, string JustificationEn, string Status);

    private readonly HashSet<long> selectedRequests = [];
    private Task pendingRejection = Task.CompletedTask;

    /// <summary>Сбрасывает выделение и ожидание операций предыдущего сеанса при выходе.</summary>
    private void ClearRequestSelection()
    {
        selectedRequests.Clear();
        pendingRejection = Task.CompletedTask;
    }

    /// <summary>Загружает ожидающие заявки при открытии страницы и повторно после отклонения.</summary>
    private FrameworkElement RequestsPage()
    {
        int session = SessionId;
        var content = new Border();
        var notice = LabelText("");
        notice.Visibility = Visibility.Collapsed;
        var count = LabelText("", 14, "Muted");
        count.Margin = new Thickness(5, 0, 0, 0);
        AgentRequest[] pending = [];
        var page = new Border();
        var actions = new StackPanel { Orientation = Orientation.Horizontal };
        var approve = Btn(T("Одобрить", "Approve"), () => ApproveAsync(Selected()), true);
        approve.Margin = new Thickness(0, 0, 8, 0);
        actions.Children.Add(approve);
        actions.Children.Add(Btn(T("Отклонить", "Reject"), () => RejectAsync(Selected())));
        var refresh = Btn(T("Обновить", "Refresh"), RefreshAsync);
        refresh.VerticalAlignment = VerticalAlignment.Top;
        page.Child = Stack(DashboardRow(Row(actions, count), refresh),
            LabelText(T("На рассмотрении среди последних 50 заявок.", "Pending among the 50 latest requests."), 13, "Muted"),
            notice, content);
        UpdateActions();
        page.Loaded += async (_, _) => await RefreshAsync();
        return page;

        // Сохраняет порядок строк для привязки документов при групповом одобрении.
        AgentRequest[] Selected() => pending.Where(item => selectedRequests.Contains(item.Id)).ToArray();

        // Исключает отправку скрытых заявок при ошибке загрузки.
        void UpdateActions()
        {
            int total = pending.Length == 0 ? 0 : selectedRequests.Count;
            actions.IsEnabled = total > 0;
            count.Text = T($"Выбрано {total}", $"Selected {total}");
        }

        // Ждёт решения с предыдущего экземпляра страницы после переключения вкладки.
        async Task RefreshAsync()
        {
            page.IsEnabled = false;
            content.Child = null;
            pending = [];
            UpdateActions();
            await pendingRejection;
            if (!page.IsLoaded || session != SessionId) return;
            await RunDashboardAsync(notice, T("Не удалось получить заявки", "Could not load requests"), async () =>
            {
                var all = await ReadDashboardAsync<AgentRequest[]>("/api/local/agent-requests");
                if (!page.IsLoaded || session != SessionId) return;
                if (all.Any(item => item is null) || all.DistinctBy(item => item.Id).Count() != all.Length)
                    throw new JsonException();
                pending = all.Where(item => item.Status == "pending").ToArray();
                selectedRequests.IntersectWith(pending.Select(request => request.Id));
                UpdateActions();
                content.Child = pending.Length == 0
                    ? Card(LabelText(T("В этой выборке нет ожидающих заявок", "No pending requests in this selection"), 14, "Muted"))
                    : RequestList(pending, RejectAsync, UpdateActions);
            });
            page.IsEnabled = true;
        }

        // Блокирует все решения до получения ответа для текущего набора идентификаторов.
        async Task RejectAsync(AgentRequest[] requests)
        {
            page.IsEnabled = false;
            var result = RunDashboardAsync(notice, T("Не удалось отклонить заявки", "Could not reject requests"),
                () => SubmitDecisionAsync(requests, false));
            pendingRejection = result;
            if (await result && page.IsLoaded) await RefreshAsync();
            page.IsEnabled = true;
        }
    }

    /// <summary>Отправляет одно пакетное решение и очищает выбор только при подтверждении сервера.</summary>
    private async Task SubmitDecisionAsync(AgentRequest[] requests, bool approve)
    {
        int session = SessionId;
        var route = approve ? "/api/local/agent-requests/approve" : "/api/local/agent-requests/reject";
        var result = await Api.PostAsync(route, new { request_ids = requests.Select(item => item.Id).ToArray() });
        if (!result.TryGetProperty("status", out var status) || status.GetString() != "ok")
            throw new JsonException();
        if (session == SessionId) selectedRequests.Clear();
    }

    /// <summary>Синхронизирует групповой выбор с доступностью действий отдельных карточек.</summary>
    private StackPanel RequestList(AgentRequest[] requests, Func<AgentRequest[], Task> reject, Action updateToolbar)
    {
        var singles = new List<UIElement>();
        var cards = new List<UIElement>();
        foreach (var item in requests)
        {
            var title = RequestTitle(item);
            var checkbox = new CheckBox
            {
                IsChecked = selectedRequests.Contains(item.Id),
                VerticalAlignment = VerticalAlignment.Top,
                Margin = new Thickness(0, 4, 4, 0)
            };
            System.Windows.Automation.AutomationProperties.SetLabeledBy(checkbox, title);
            checkbox.Click += (_, _) =>
            {
                if (checkbox.IsChecked == true) selectedRequests.Add(item.Id);
                else selectedRequests.Remove(item.Id);
                updateToolbar();
                foreach (var panel in singles) panel.IsEnabled = selectedRequests.Count == 0;
            };
            var accept = Btn(T("Принять", "Accept"), () => ApproveAsync([item]));
            var decline = Btn(T("Отклонить", "Reject"), () => reject([item]));
            accept.Padding = decline.Padding = new Thickness(14, 5, 14, 5);
            decline.Margin = new Thickness(0, 6, 0, 0);
            var actions = new StackPanel
            {
                Children = { accept, decline }, VerticalAlignment = VerticalAlignment.Center,
                IsEnabled = selectedRequests.Count == 0, Margin = new Thickness(20, 0, 0, 0)
            };
            singles.Add(actions);
            var header = Row(title, Badge(T("Ожидает", "Pending"), "Accent"), Badge(AgentName(item.AgentName)));
            var reason = RequestReason(item);
            reason.Margin = new Thickness(0, 7, 0, 0);
            var details = new DockPanel
            {
                VerticalAlignment = VerticalAlignment.Center,
                Children = { checkbox, new StackPanel { Children = { header, reason } } }
            };
            var card = Card(DashboardRow(details, actions));
            card.Padding = new Thickness(18, 14, 18, 14);
            cards.Add(card);
        }
        return Stack(cards.ToArray());
    }

    /// <summary>Показывает локализованное название запрошенного документа.</summary>
    private TextBlock RequestTitle(AgentRequest item) => LabelText(T(item.DocumentNameRu, item.DocumentNameEn), 16, "Text", true);

    /// <summary>Показывает обоснование заявки на языке интерфейса.</summary>
    private TextBlock RequestReason(AgentRequest item) => LabelText(T(item.JustificationRu, item.JustificationEn), 14, "Muted");

    /// <summary>Привязывает файл к каждой заявке и передаёт пакет в RAG только после успешного одобрения.</summary>
    private Task ApproveAsync(AgentRequest[] requests)
    {
        var files = new Dictionary<long, string>();
        var notice = LabelText("", 14, "Error");
        notice.Visibility = Visibility.Collapsed;
        var body = new Border();
        var dialog = Dialog(T("Прикрепить документы", "Attach documents"), body, 660);
        var confirm = Btn(T("Подтвердить и загрузить в RAG", "Confirm and upload to RAG"), ConfirmAsync, true);
        confirm.IsEnabled = false;
        var cards = new List<UIElement>();
        foreach (var item in requests)
        {
            var filename = LabelText(T("Файл не выбран", "No file selected"), 13, "Muted");
            var choose = Btn(T("Выбрать файл", "Select file"), () =>
            {
                var picker = new OpenFileDialog { Title = T(item.DocumentNameRu, item.DocumentNameEn) };
                if (picker.ShowDialog(Window.GetWindow(filename)) == true)
                {
                    files[item.Id] = picker.FileName;
                    filename.Text = Path.GetFileName(picker.FileName);
                    filename.ToolTip = picker.FileName;
                    filename.Foreground = Ink("Accent");
                    confirm.IsEnabled = files.Count == requests.Length;
                }
                return Task.CompletedTask;
            });
            cards.Add(Card(Stack(LabelText(AgentName(item.AgentName), 13, "Muted"), RequestTitle(item),
                RequestReason(item), DashboardRow(filename, choose))));
        }
        body.Child = Stack(Stack(cards.ToArray()), notice, confirm);
        dialog.Closing += (_, e) => e.Cancel = !body.IsEnabled && Authenticated;
        if (dialog.ShowDialog() == true)
            QueueFiles(requests.Select(item => (files[item.Id], item.AgentName)), "Одобрение заявки агента");
        return Task.CompletedTask;

        // Не допускает повторного POST или смены файла, пока сервер принимает решение.
        async Task ConfirmAsync()
        {
            if (files.Values.Any(path => !File.Exists(path)))
            {
                notice.Text = T("Проверь доступность выбранных файлов", "Check that the selected files are available");
                notice.Visibility = Visibility.Visible;
                return;
            }
            body.IsEnabled = false;
            bool accepted = await RunDashboardAsync(notice, T("Не удалось одобрить заявки", "Could not approve requests"),
                () => SubmitDecisionAsync(requests, true));
            body.IsEnabled = true;
            if (accepted && dialog.IsVisible) dialog.DialogResult = true;
        }
    }
}
