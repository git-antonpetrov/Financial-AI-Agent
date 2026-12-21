using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class RequestsView : UserControl
{
    public RequestsView() => InitializeComponent();

    private RequestsViewModel Model => (RequestsViewModel)DataContext!;

    private async void Approve(object? sender, RoutedEventArgs e)
    {
        var model = Model;
        if (!model.CanDecide || TopLevel.GetTopLevel(this) is not Window owner) return;
        var dialog = new ApprovalDialog { DataContext = model };
        using var registration = model.Token.Register(() =>
            Avalonia.Threading.Dispatcher.UIThread.Post(() => { if (dialog.IsVisible) dialog.Close(); }));
        if (await dialog.ShowDialog<bool>(owner)) await model.DecideAsync(true);
    }

    private async void Reject(object? sender, RoutedEventArgs e) => await Model.DecideAsync(false);
    private void Open(object? sender, RoutedEventArgs e)
    {
        if (sender is Button { Tag: Guid id }) Model.OpenRevision?.Invoke(id);
    }
}
