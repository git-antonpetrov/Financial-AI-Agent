using System.Text.Json;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Показывает доступ, заявки, привязанные редакции и состояние очереди локального API.</summary>
internal partial class WorkspaceView : UserControl
{
    private readonly WorkspaceViewModel model = new();
    private (string Instance, string Session)? owner;
    private bool refreshing;
    private long generation;

    internal Func<string, string, string, string, Task<bool>>? SignInAsync { get; set; }
    internal IStorageFolder? InitialFolder { get; set; }

    /// <summary>Инициализирует экран до первого ответа API.</summary>
    public WorkspaceView()
    {
        InitializeComponent();
        _ = new OtpDigitsBinding(Otp);
        SetLanguage(false);
    }

    /// <summary>Переводит подписи и содержимое таблицы с сохранением выделения.</summary>
    internal void SetLanguage(bool english)
    {
        model.English = english;
        DataContext = model.Text;
        Notice.Text = "";
        RefreshRows();
        RefreshProgress();
    }

    /// <summary>Сбрасывает данные при смене владельца и отражает актуальную очередь.</summary>
    internal void UpdateState(ApplicationState state)
    {
        (string, string)? next = state.Authenticated ? (state.InstanceId, state.SessionId) : null;
        if (owner != next)
        {
            owner = next;
            Password.Clear();
            Otp.Clear();
            Notice.Text = "";
            ClearRequests();
        }
        Login.IsVisible = !state.Authenticated;
        Data.IsVisible = state.Authenticated;
        model.UpdateJobs(state.Authenticated ? state.Jobs : null);
        RefreshProgress();
    }

    /// <summary>Показывает долю завершённых заданий, включая ошибки и отмены.</summary>
    private void RefreshProgress()
    {
        ProgressLabel.Text = $"{model.Text.Jobs}  {model.Finished} / {model.Total}";
        Progress.Maximum = Math.Max(1, model.Total);
        Progress.Value = model.Finished;
    }

    /// <summary>Принимает выборку заявок только для действующего сеанса.</summary>
    internal void UpdateRequests(JsonElement requests)
    {
        if (owner is null) return;
        model.Load(requests);
        generation++;
        RefreshRows();
    }

    /// <summary>Инвалидирует открытые диалоги сохранения и сбрасывает данные при потере доступа.</summary>
    internal void ClearRequests()
    {
        generation++;
        model.Clear();
        RefreshRows();
    }

    /// <summary>Восстанавливает выбор по идентификаторам, если заявки остались в списке.</summary>
    private void RefreshRows()
    {
        var ids = Requests.SelectedItems!.Cast<RequestRow>().Select(row => row.Id).ToHashSet();
        RequestRow[] rows = model.Rows();
        refreshing = true;
        try
        {
            Requests.SelectedItems!.Clear();
            Requests.ItemsSource = rows;
            foreach (RequestRow row in rows)
                if (ids.Contains(row.Id)) Requests.SelectedItems!.Add(row);
        }
        finally
        {
            refreshing = false;
        }
        ShowSelection();
    }

    /// <summary>Отображает изменения после завершения группового выбора.</summary>
    private void SelectionChanged(object? sender, SelectionChangedEventArgs args)
    {
        if (!refreshing) ShowSelection();
    }

    /// <summary>Показывает подробности первой выделенной заявки.</summary>
    private void ShowSelection()
    {
        Count.Text = $"{model.Text.Requests}  {Requests.SelectedItems!.Count} / {Requests.ItemCount}";
        var current = Requests.SelectedItems.Cast<RequestRow>().FirstOrDefault();
        Revisions.ItemsSource = current?.Revisions;
        Reason.Text = current?.Reason ?? "";
        Save.IsEnabled = !string.IsNullOrEmpty(Reason.Text);
    }

    /// <summary>Переводит фокус к коду или подтверждает форму по Enter.</summary>
    private void LoginKeyDown(object? sender, KeyEventArgs args)
    {
        if (args.Key != Key.Enter) return;
        args.Handled = true;
        if (sender == Password) Otp.Focus();
        else Submit(sender, args);
    }

    /// <summary>Проверяет поля перед передачей в оболочку и сразу очищает секреты.</summary>
    private async void Submit(object? sender, RoutedEventArgs args)
    {
        if (!Login.IsEffectivelyEnabled || owner != null || SignInAsync is not { } submit) return;
        if (string.IsNullOrWhiteSpace(ServerUrl.Text) || string.IsNullOrWhiteSpace(Username.Text)
            || string.IsNullOrWhiteSpace(Password.Text) || Otp.Text is not { Length: 6 } otp || !otp.All(char.IsAsciiDigit))
        {
            Notice.Text = model.Text.Invalid;
            return;
        }
        Login.IsEnabled = false;
        Notice.Text = "";
        try
        {
            Task<bool> response = submit(ServerUrl.Text.Trim(), Username.Text.Trim(), Password.Text, otp);
            Password.Clear();
            Otp.Clear();
            if (!await response && owner == null) Notice.Text = model.Text.Denied;
        }
        finally
        {
            Login.IsEnabled = true;
        }
    }

    /// <summary>Проверяет системный выбор файла без чтения и отправки содержимого.</summary>
    private async void ChooseFile(object? sender, RoutedEventArgs args)
    {
        if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } storage) return;
        var session = owner;
        try
        {
            var files = await storage.OpenFilePickerAsync(new()
            {
                Title = model.Text.Choose, SuggestedStartLocation = InitialFolder
            });
            foreach (IStorageFile file in files)
            {
                using (file)
                    if (session == owner) Notice.Text = $"{model.Text.Selected} · {file.Name}";
            }
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            Notice.Text = model.Text.FileError;
        }
    }

    /// <summary>Сохраняет обоснование выбранной заявки в UTF-8 после подтверждения системного диалога.</summary>
    private async void SaveReason(object? sender, RoutedEventArgs args)
    {
        if (TopLevel.GetTopLevel(this)?.StorageProvider is not { } storage
            || Requests.SelectedItems!.Cast<RequestRow>().FirstOrDefault() is not { } row)
            return;
        long version = generation;
        try
        {
            using IStorageFile? file = await storage.SaveFilePickerAsync(new()
            {
                Title = model.Text.Save, SuggestedFileName = $"request-{row.Id}.txt",
                SuggestedStartLocation = InitialFolder,
                FileTypeChoices = [FilePickerFileTypes.TextPlain], ShowOverwritePrompt = true
            });
            if (file is null || version != generation) return;
            await using (Stream stream = await file.OpenWriteAsync())
            {
                if (version != generation) return;
                if (stream.CanSeek) stream.SetLength(0);
                await using var writer = new StreamWriter(stream);
                await writer.WriteAsync(row.Reason);
            }
            if (version == generation) Notice.Text = model.Text.Saved;
        }
        catch (Exception error) when (error is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            Notice.Text = model.Text.FileError;
        }
    }
}
