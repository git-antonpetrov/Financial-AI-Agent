using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Подтверждает привязку первым одноразовым кодом на странице настройки.</summary>
internal sealed partial class PairingView : UserControl
{
    public PairingView() => InitializeComponent();

    internal Action? Cancelled { get; init; }
    private SignInViewModel Model => (SignInViewModel)DataContext!;

    /// <summary>Запрашивает параметры сразу, если пароль уже введён.</summary>
    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        SetPasswordVisible(false);
        if (string.IsNullOrWhiteSpace(PairPassword.Text)) PairPassword.Focus();
        else Request(this, new RoutedEventArgs());
    }

    /// <summary>Синхронизирует кнопку и маску при потере фокуса.</summary>
    private void MaskPassword(object? sender, RoutedEventArgs args)
    {
        SetPasswordVisible(false);
    }

    /// <summary>Переключает маскировку без копирования пароля.</summary>
    private void TogglePassword(object? sender, RoutedEventArgs args)
    {
        if (Model.Pairing.Visible || Model.Busy) return;
        PairPassword.Focus();
        SetPasswordVisible(!PairPassword.RevealPassword);
        PairPassword.CaretIndex = PairPassword.Text?.Length ?? 0;
    }

    /// <summary>Синхронизирует кнопку показа с полем пароля.</summary>
    private void SetPasswordVisible(bool visible)
    {
        PairPassword.RevealPassword = visible;
        SignInView.UpdatePasswordButton(Reveal, Eye, visible, Model.Text);
    }

    /// <summary>Переводит фокус к коду после получения ключа.</summary>
    private async void Request(object? sender, RoutedEventArgs args)
    {
        SetPasswordVisible(false);
        await Model.PairAsync(PairPassword.Text);
        if (Model.Pairing.Visible) FirstFactor.Code.Focus();
        else PairPassword.Focus();
    }

    /// <summary>Оставляет ключ на экране для повторной попытки при неверном коде.</summary>
    private async void Verify(object? sender, RoutedEventArgs args)
    {
        string? code = FirstFactor.Code.Text;
        FirstFactor.Code.Clear();
        await Model.LoginAsync(PairPassword.Text, code, verifying: true);
        if (IsLoaded && Model.Pairing.Visible) FirstFactor.Code.Focus();
    }

    /// <summary>Отменяет привязку между запросами.</summary>
    private void Cancel(object? sender, RoutedEventArgs args)
    {
        if (Model.Busy) return;
        Model.Message = "";
        Model.Pairing.Clear();
        Cancelled?.Invoke();
    }

    /// <summary>Очищает пароль, ключ и одноразовый код при уходе со страницы.</summary>
    protected override void OnDetachedFromVisualTree(Avalonia.VisualTreeAttachmentEventArgs e)
    {
        PairPassword.RevealPassword = false;
        PairPassword.Clear();
        FirstFactor.Code.Clear();
        Model.Pairing.Clear();
        base.OnDetachedFromVisualTree(e);
    }
}
