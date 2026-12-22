using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает разметку с моделью раздела и системными диалогами.</summary>
internal sealed partial class CatalogView : UserControl
{
    /// <summary>Смягчает переходы между каталогом, историей и страницей редакции.</summary>
    public CatalogView()
    {
        InitializeComponent();
        DataContextChanged += (_, _) =>
        {
            if (DataContext is not CatalogViewModel model) return;
            var page = (model.Mode, model.ShowingDetails);
            model.PropertyChanged += (_, _) =>
            {
                var next = (model.Mode, model.ShowingDetails);
                if (next == page) return;
                page = next;
                if (IsLoaded) Shell.Animate(this);
            };
        };
    }

    private CatalogViewModel Model => (CatalogViewModel)DataContext!;
    private async void QueryKeyDown(object? sender, Avalonia.Input.KeyEventArgs e)
    {
        if (e.Key != Avalonia.Input.Key.Enter || Model.Busy) return;
        e.Handled = true;
        await Model.LoadAsync(CatalogMode.Catalog);
    }

    private async void Filter(object? sender, RoutedEventArgs e)
    {
        if (sender is not Button { DataContext: StatusFilter status } || Model.Busy) return;
        Model.Status = status.Index;
        await Model.LoadAsync(CatalogMode.Catalog);
    }

    private async void Refresh(object? sender, RoutedEventArgs e) => await Model.RefreshAsync();
    private async void Browse(object? sender, RoutedEventArgs e) => await Model.LoadAsync(CatalogMode.Catalog);
    private async void Registry(object? sender, RoutedEventArgs e) => await Model.LoadAsync(CatalogMode.Registry);
    private async void Events(object? sender, RoutedEventArgs e) => await Model.LoadAsync(CatalogMode.History);
    private async void Search(object? sender, RoutedEventArgs e) => await Model.LoadAsync(Model.Mode);
    private async void Reset(object? sender, RoutedEventArgs e) => await Model.ResetAsync();
    private async void Previous(object? sender, RoutedEventArgs e) => await Model.MoveAsync(-1);
    private async void Next(object? sender, RoutedEventArgs e) => await Model.MoveAsync(1);
    private async void Details(object? sender, RoutedEventArgs e)
    {
        if (Model.Selected?.Revision is Guid id) await Model.ShowRevisionAsync(id);
    }
}
