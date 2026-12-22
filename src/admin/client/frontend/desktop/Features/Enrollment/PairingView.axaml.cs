using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Подтверждает привязку первым одноразовым кодом в отдельном окне.</summary>
internal sealed partial class PairingView : Window
{
    public PairingView() => InitializeComponent();

    private SignInViewModel Model => (SignInViewModel)DataContext!;

    /// <summary>Запрашивает параметры сразу, если пароль уже введён.</summary>
    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        SetPasswordVisible(false);
        if (string.IsNullOrWhiteSpace(PairPassword.Text)) PairPassword.Focus();
        else Request(this, new RoutedEventArgs());
    }

    /// <summary>Переключает маскировку без копирования пароля.</summary>
    private void TogglePassword(object? sender, RoutedEventArgs args)
    {
        SetPasswordVisible(!PairPassword.RevealPassword);
        PairPassword.Focus();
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
        if (!IsVisible) return;
        if (!Model.Pairing.Visible) Close();
        else FirstFactor.Code.Focus();
    }

    /// <summary>Отменяет привязку до следующего запроса.</summary>
    private void Cancel(object? sender, RoutedEventArgs args) => Close();

    /// <summary>Не прерывает подтверждение закрытием окна.</summary>
    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (Model.Busy && !Model.Token.IsCancellationRequested) e.Cancel = true;
        base.OnClosing(e);
    }

    /// <summary>Очищает пароль, ключ и одноразовый код.</summary>
    protected override void OnClosed(EventArgs e)
    {
        PairPassword.RevealPassword = false;
        PairPassword.Clear();
        FirstFactor.Code.Clear();
        Model.Pairing.Clear();
        Model.Message = "";
        base.OnClosed(e);
    }
}
