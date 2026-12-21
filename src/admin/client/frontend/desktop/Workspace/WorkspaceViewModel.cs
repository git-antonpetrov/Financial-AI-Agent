using System.Text.Json;
using System.Text.Json.Serialization;

namespace FinancialAdmin.Desktop;

/// <summary>Содержит подписи и сообщения раздела на выбранном языке.</summary>
internal sealed record WorkspaceText(
    string Server, string User, string Password, string SignIn, string Agent, string Document, string Status,
    string Requests, string Reason, string Revisions, string Choose, string Save, string Jobs, string Denied,
    string Invalid, string Selected, string Saved, string FileError)
{
    internal static readonly WorkspaceText Russian = new(
        "Адрес сервера", "Логин", "Пароль", "Войти", "Агент", "Документ", "Статус",
        "Заявки · выбрано", "Обоснование", "Связанные редакции", "Выбрать файл", "Сохранить текст",
        "Завершено заданий", "Не удалось войти.", "Укажи сервер, логин, пароль и шесть цифр 2FA.",
        "Выбран файл (без отправки)", "Текст сохранён.", "Не удалось выполнить операцию с файлом.");

    internal static readonly WorkspaceText English = new(
        "Server address", "Username", "Password", "Sign in", "Agent", "Document", "Status",
        "Requests · selected", "Justification", "Linked revisions", "Choose file", "Save text",
        "Finished jobs", "Sign-in failed.", "Enter server, username, password and six 2FA digits.",
        "Selected file (no upload)", "Text saved.", "File operation failed.");
}

/// <summary>Представляет переведённую строку таблицы и данные для подробного просмотра.</summary>
internal sealed record RequestRow(long Id, string Agent, string Title, string Status, string Reason, string[] Revisions);

/// <summary>Готовит строки таблицы из ответа локального API и считает завершённые задания.</summary>
internal sealed class WorkspaceViewModel
{
    /// <summary>Читает ссылки на редакции из заявки.</summary>
    private sealed record Revision(string RevisionId, string DocumentId);

    /// <summary>Сохраняет исходные названия и обоснования до следующего запроса.</summary>
    private sealed record Request(long Id, string AgentName, string DocumentNameRu, string DocumentNameEn,
        string JustificationRu, string JustificationEn, string Status, Revision[]? LinkedRevisions);

    private static readonly JsonSerializerOptions Options = new() { PropertyNamingPolicy = JsonNamingPolicy.SnakeCaseLower };
    private Request[] requests = [];
    internal bool English { get; set; }
    internal WorkspaceText Text => English ? WorkspaceText.English : WorkspaceText.Russian;
    internal int Finished { get; private set; }
    internal int Total { get; private set; }

    /// <summary>Заменяет предыдущую выборку целиком.</summary>
    internal void Load(JsonElement data)
    {
        var next = data.Deserialize<Request[]>(Options) ?? throw new JsonException();
        var ids = new HashSet<long>();
        if (next.Any(row => row == null || row.Id <= 0 || !ids.Add(row.Id))) throw new JsonException();
        requests = next;
    }

    /// <summary>Удаляет данные прежнего сеанса.</summary>
    internal void Clear() => requests = [];

    /// <summary>Обновляет прогресс очереди без пересоздания строк заявок.</summary>
    internal void UpdateJobs(ApplicationState.Job[]? jobs)
    {
        Total = jobs?.Length ?? 0;
        Finished = jobs?.Count(job => job.Status is "done" or "completed" or "error" or "cancelled") ?? 0;
    }

    /// <summary>Выбирает непустой вариант даже при отсутствии перевода.</summary>
    private string Translate(string ru, string en) =>
        string.IsNullOrWhiteSpace(en) || (!English && !string.IsNullOrWhiteSpace(ru)) ? ru : en;

    /// <summary>Возвращает строки в исходном порядке ответа.</summary>
    internal RequestRow[] Rows() => requests.Select(item => new RequestRow(item.Id, item.AgentName,
        Translate(item.DocumentNameRu, item.DocumentNameEn), item.Status,
        Translate(item.JustificationRu, item.JustificationEn),
        item.LinkedRevisions?.OfType<Revision>().Select(rev => $"{rev.DocumentId} · {rev.RevisionId}").ToArray()
            ?? [])).ToArray();
}
