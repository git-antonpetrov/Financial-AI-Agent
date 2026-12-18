using System.IO;
using System.Security;
using Microsoft.Win32;

namespace FinancialAdmin;

/// <summary>Показывает редакцию из реестра и управляет повторной обработкой.</summary>
public sealed partial class MainWindow
{
    private const string RegistryRoute = "/api/local/documents/registry";
    private sealed record Revision(Guid RevisionId, string Filename, string Stage, string Publication, string LegalStatus);

    private string RevisionState(Revision item) => string.Join("\n",
        T("Обработка   ", "Processing   ") + StageName(item.Stage),
        T("Публикация   ", "Publication   ") + DocumentStatus(item.Publication),
        T("Юридическое действие   ", "Legal effect   ") + DocumentStatus(item.LegalStatus));

    private Border RevisionCard(Revision item)
    {
        int session = SessionId;
        string path = $"{RegistryRoute}/{item.RevisionId:D}";
        var status = LabelText(RevisionState(item), 14, "Muted");
        var notice = LabelText("");
        notice.Visibility = Visibility.Collapsed;
        var details = new Border();
        var queued = LabelText("", 14, "Accent");
        queued.Visibility = Visibility.Collapsed;
        var controls = Row();
        controls.Children.Add(Btn(T("Карточка", "Details"), () => Execute(Read)));
        controls.Children.Add(Btn(T("Сохранить оригинал", "Save original"), () => Execute(Download)));
        controls.Children.Add(Btn(T("Повторить обработку", "Reprocess"), () => Execute(() => Queue("reprocess"))));
        controls.Children.Add(Btn(T("Переиндексировать", "Reindex"), () => Execute(() => Queue("reindex"))));
        return Card(Stack(LabelText(item.Filename, 16, bold: true), status, controls, notice, queued, details));

        async Task Execute(Func<Task> action)
        {
            if (!controls.IsEnabled || !Authenticated || SessionId != session) return;
            controls.IsEnabled = false;
            queued.Visibility = Visibility.Collapsed;
            try
            {
                await RunDashboardAsync(notice, T("Операция недоступна", "Operation unavailable"), action);
            }
            finally { controls.IsEnabled = true; }
        }

        async Task Read()
        {
            details.Child = null;
            var data = await Api.GetAsync(path);
            if (!controls.IsLoaded || session != SessionId) return;
            status.Text = RevisionState(data.Deserialize<Revision>(DashboardJson) ?? throw new JsonException());
            var fields = new StackPanel();
            if (data.TryGetProperty("truncated", out var truncated) && truncated.ValueKind == JsonValueKind.True)
                fields.Children.Add(LabelText(T(
                    "Показана только часть документа. Чтобы получить полный файл, нажми «Сохранить оригинал».",
                    "Only part of the document is shown. To get the full file, select “Save original”."),
                    14, "Text", true));
            void Field(string key, string label)
            {
                if (!data.TryGetProperty(key, out var value)) return;
                var text = DisplayValue(value);
                fields.Children.Add(new Expander
                {
                    Header = label, Margin = new Thickness(0, 6, 0, 0),
                    Content = new TextBox
                    {
                        Text = string.IsNullOrWhiteSpace(text) ? "—" : text, IsReadOnly = true,
                        TextWrapping = TextWrapping.Wrap, MaxHeight = 320, VerticalScrollBarVisibility = ScrollBarVisibility.Auto
                    }
                });
            }
            Field("text", T("Текст", "Text"));
            Field("structure", T("Структура", "Structure"));
            Field("categories", T("Категории", "Categories"));
            Field("requisites", T("Реквизиты", "References"));
            Field("revisions", T("Редакции документа", "Document revisions"));
            Field("relations", T("Связи", "Relations"));
            Field("quality", T("Качество", "Quality"));
            Field("issues", T("Замечания", "Issues"));
            details.Child = fields;
        }

        async Task Queue(string action)
        {
            var result = await Api.PostAsync(path + "/" + action);
            if (!controls.IsLoaded || session != SessionId) return;
            if (result.GetProperty("status").GetString() != "queued") throw new JsonException();
            details.Child = null;
            queued.Text = T("Принято в очередь. Обнови карточку для проверки.", "Queued. Reopen details to check progress.");
            queued.Visibility = Visibility.Visible;
        }

        async Task Download()
        {
            var picker = new SaveFileDialog { FileName = Path.GetFileName(item.Filename), OverwritePrompt = true };
            if (picker.ShowDialog(this) != true || SessionId != session) return;
            var temp = Path.Combine(Path.GetDirectoryName(picker.FileName)!, Path.GetRandomFileName());
            try
            {
                var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                try
                {
                    await using (stream)
                        await Api.DownloadAsync(path + "/original", stream, queueLifetime.Token);
                    if (session == SessionId && Authenticated) File.Move(temp, picker.FileName, true);
                }
                finally { File.Delete(temp); }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException)
            {
                throw new IOException("Access denied", ex);
            }
        }
    }

    private static string DisplayValue(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.Array => string.Join("\n", value.EnumerateArray().Select(DisplayValue)),
        JsonValueKind.Object => string.Join("\n", value.EnumerateObject().Select(x => x.Name + "   " + DisplayValue(x.Value))),
        _ => value.ToString()
    };
}
