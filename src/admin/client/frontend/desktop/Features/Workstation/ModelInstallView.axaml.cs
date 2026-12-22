using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает экран загрузки и установки локальной модели с визуальным деревом.</summary>
internal sealed partial class ModelInstallView : UserControl
{
    public ModelInstallView() => InitializeComponent();

    private ModelInstallViewModel Model => (ModelInstallViewModel)DataContext!;

    /// <summary>Отменяет активную загрузку модели.</summary>
    private async void CancelClicked(object? sender, RoutedEventArgs e) => await Model.CancelAsync();

    /// <summary>Повторяет загрузку и проверку модели после ошибки или отмены.</summary>
    private async void RetryClicked(object? sender, RoutedEventArgs e) => await Model.StartInstallAsync();

    /// <summary>Останавливает загрузку при необходимости и возвращает пользователя на диагностику.</summary>
    private async void BackClicked(object? sender, RoutedEventArgs e) => await Model.ReturnToDiagnosticsAsync();
}
