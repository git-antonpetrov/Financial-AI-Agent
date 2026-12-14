namespace FinancialAdmin;

/// <summary>Управляет статусом агента и отображает историю его открытых ключей.</summary>
public sealed partial class MainWindow
{
    /// <summary>Описывает общедоступные сведения о ключе без его содержимого.</summary>
    private sealed record AgentKey(string Kid, string Status, string Fingerprint, string? ExpiresAt = null, bool? IsRevoked = null);

    /// <summary>Хранит статус агента и идентификатор ключа на момент загрузки списка.</summary>
    private sealed record AgentInfo(string Name, string Status, string? ActiveKeyId = null, AgentKey[]? Keys = null);

    /// <summary>Загружает актуальный список при открытии окна и после изменения статуса или отзыва ключа.</summary>
    private Task ShowAgentsAsync()
    {
        var notice = LabelText("");
        var list = new Border();
        var body = new Border();
        var dialog = Dialog(T("Ключи и безопасность агентов", "Agent keys and security"), body, 780);
        // Сохраняет положение окна при асинхронной подмене заглушки списком ключей.
        dialog.SizeToContent = SizeToContent.Manual;
        dialog.Height = Math.Min(660, dialog.MaxHeight);
        bool updating = false;
        dialog.Closing += (_, e) => e.Cancel = updating && Authenticated;
        var refresh = Btn(T("Обновить", "Refresh"), ReloadAsync);
        var close = Btn(T("Закрыть", "Close"), () =>
        {
            Window.GetWindow(list)?.Close();
            return Task.CompletedTask;
        });
        body.Child = Stack(LabelText(T("Ключи и статус", "Keys and status"), 26),
            LabelText(T("Управляй доступом агентов и проверяй их ключи.", "Manage agent access and review their keys."), 15, "Muted"),
            DashboardRow(notice, Row(refresh, close)), list);
        dialog.Loaded += async (_, _) => await ReloadAsync();
        dialog.ShowDialog();
        return Task.CompletedTask;

        // Блокирует действия до завершения запроса, не позволяя повторно использовать устаревшие данные.
        async Task ReloadAsync()
        {
            body.IsEnabled = false;
            list.Child = null;
            await RunDashboardAsync(notice, T("Не удалось получить список агентов", "Could not load agents"), async () =>
            {
                var agents = await ReadDashboardAsync<AgentInfo[]>("/api/local/agents");
                if (agents.Any(agent => agent is null || agent.Name.Length is 0 or > 50 ||
                    agent.Name.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not ('_' or '-')) ||
                    agent.Keys?.Any(key => key is null) == true))
                    throw new JsonException();
                list.Child = agents.Length == 0
                    ? Card(LabelText(T("Нет зарегистрированных агентов", "No registered agents"), 14, "Muted"))
                    : Stack(agents.Select(agent => AgentCard(agent, ChangeAsync)).ToArray());
            });
            body.IsEnabled = true;
        }

        // Запрашивает причину до отправки отзыва и сохраняет привязку к показанному идентификатору ключа.
        async Task ChangeAsync(AgentInfo agent, string operation)
        {
            object? request = null;
            if (operation == "revoke")
            {
                string? reason = RevocationReason(agent);
                if (reason is null) return;
                request = new { kid = agent.ActiveKeyId, reason };
            }
            updating = true;
            body.IsEnabled = false;
            bool changed = await RunDashboardAsync(notice,
                T("Не удалось изменить состояние агента. Обнови список.", "Operation failed. Refresh the list."),
                async () =>
                {
                    string name = Uri.EscapeDataString(agent.Name);
                    await Api.PostAsync($"/api/local/agents/{name}/{operation}", request);
                });
            updating = false;
            body.IsEnabled = true;
            if (!changed) list.Child = null;
            else if (dialog.IsVisible) await ReloadAsync();
        }
    }

    /// <summary>Выбирает действия по статусу и показывает идентификатор, отпечаток и срок действия каждого ключа.</summary>
    private Border AgentCard(AgentInfo agent, Func<AgentInfo, string, Task> change)
    {
        bool active = agent.Status == "active";
        var actions = active
            ? Row(Btn(T("Отозвать ключ", "Revoke key"), () => change(agent, "revoke")),
                Btn(T("Приостановить", "Suspend"), () => change(agent, "suspend")))
            : Row(Btn(T("Возобновить", "Reactivate"), () => change(agent, "reactivate"), true));
        var title = Stack(LabelText(agent.Name, 17, "Text", true),
            LabelText(agent.Status, 13, active ? "Accent" : "Error"));
        var rows = new List<UIElement>
        {
            DashboardRow(title, actions),
            LabelText(T("Статус ключа в реестре и срок действия", "Registered key status and expiry"), 13, "Muted")
        };
        foreach (var key in agent.Keys ?? [])
        {
            var expired = DateTimeOffset.TryParse(key.ExpiresAt, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.AssumeUniversal, out var until) && until <= DateTimeOffset.UtcNow;
            string color = key.IsRevoked == true || key.Status == "revoked" || expired ? "Error" : "Muted";
            var state = key.IsRevoked == true ? "revoked" : key.Status;
            if (expired) state += T("   ·   Истёк", "   ·   Expired");
            var fingerprint = LabelText(key.Fingerprint, 12, "Muted");
            fingerprint.FontFamily = new FontFamily("Consolas");
            var expiry = LabelText($"{state}    {DashboardDate(key.ExpiresAt)}", 13, color);
            rows.Add(Stack(DashboardRow(LabelText(key.Kid, 14), expiry), fingerprint));
        }
        if (agent.Keys is not { Length: > 0 })
            rows.Add(LabelText(agent.Keys == null ? T("Нет данных о ключах", "Key data unavailable")
                : T("Ключей нет", "No keys registered"), 14, "Muted"));
        return Card(Stack(rows.ToArray()));
    }

    /// <summary>Различает отмену отзыва и подтверждение с причиной по умолчанию.</summary>
    private string? RevocationReason(AgentInfo agent)
    {
        var reason = new TextBox { MaxLength = 255 };
        string target = agent.ActiveKeyId ?? T("Все активные ключи", "All active keys");
        var confirm = Btn(T("Отозвать", "Revoke"), () =>
        {
            Window.GetWindow(reason).DialogResult = true;
            return Task.CompletedTask;
        });
        confirm.IsEnabled = false;
        reason.TextChanged += (_, _) => confirm.IsEnabled = !string.IsNullOrWhiteSpace(reason.Text);
        var cancel = Btn(T("Отмена", "Cancel"), () =>
        {
            Window.GetWindow(reason).Close();
            return Task.CompletedTask;
        });
        cancel.IsCancel = true;
        var content = Stack(LabelText(agent.Name, 17, "Text", true), LabelText(target, 14, "Muted"),
            LabelText(T("Причина отзыва", "Revocation reason")), reason, Row(cancel, confirm));
        var dialog = Dialog(T("Отозвать ключ", "Revoke key"), content);
        dialog.Loaded += (_, _) =>
        {
            reason.Focus();
            reason.SelectAll();
        };
        if (dialog.ShowDialog() != true) return null;
        return reason.Text.Trim();
    }
}
