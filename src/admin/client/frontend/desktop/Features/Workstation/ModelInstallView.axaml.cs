using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает экран загрузки и установки локальной модели с визуальным деревом.</summary>
internal sealed partial class ModelInstallView : UserControl
{
    public ModelInstallView() => InitializeComponent();

    private ModelInstallViewModel Model => (ModelInstallViewModel)DataContext!;

    /// <summary>Повторяет загрузку и проверку модели после ошибки или отмены.</summary>
    private async void RetryClicked(object? sender, RoutedEventArgs e) => await Model.StartInstallAsync();

    /// <summary>Отменяет установку модели, откатывает станцию на сервер и закрывает экран установки.</summary>
    private async void BackClicked(object? sender, RoutedEventArgs e) => await Model.CancelAndExitAsync();
}
