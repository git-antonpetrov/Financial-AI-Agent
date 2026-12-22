using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SignIn с визуальным деревом.</summary>
internal sealed partial class SignInView : UserControl
{
    public SignInView() => InitializeComponent();

    private bool openingCertificate;
    internal Action? OpenEnrollment { get; init; }

    /// <summary>Маскирует введённый пароль перед открытием сертификата.</summary>
    private void Enroll(object? sender, RoutedEventArgs e)
    {
        Password.RevealPassword = false;
        UpdateReveal();
        openingCertificate = true;
        OpenEnrollment?.Invoke();
    }

    /// <summary>Возвращает фокус после отмены проверки сертификата.</summary>
    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        openingCertificate = false;
        Password.Focus();
    }

    /// <summary>Синхронизирует кнопку и маску при потере фокуса.</summary>
    private void MaskPassword(object? sender, RoutedEventArgs args)
    {
        Password.RevealPassword = false;
        UpdateReveal();
    }

    /// <summary>Переключает видимость после возврата фокуса в поле.</summary>
    private void TogglePassword(object? sender, RoutedEventArgs e)
    {
        if (!LoginCard.IsVisible) return;
        Password.Focus();
        Password.RevealPassword = !Password.RevealPassword;
        UpdateReveal();
        Password.CaretIndex = Password.Text?.Length ?? 0;
    }

    /// <summary>Согласует состояние кнопки с полем входа.</summary>
    private void UpdateReveal()
    {
        if (DataContext is not SignInViewModel model) return;
        UpdatePasswordButton(Reveal, Eye, Password.RevealPassword, model.Text);
    }

    /// <summary>Обновляет значок и доступное имя кнопки в формах входа и привязки.</summary>
    internal static void UpdatePasswordButton(Button button, Avalonia.Controls.Shapes.Path eye, bool revealed, DesktopText text)
    {
        string caption = revealed ? text.HidePassword : text.Reveal;
        ToolTip.SetTip(button, caption);
        Avalonia.Automation.AutomationProperties.SetName(button, caption);
        eye.Data = Avalonia.Media.Geometry.Parse("M1 7Q8 -4 15 7M5 7A3 3 0 1 0 11 7A3 3 0 1 0 5 7"
            + (revealed ? " M2 0L14 12" : ""));
    }

    /// <summary>Сбрасывает привязку и видимость пароля при переключении языка.</summary>
    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        if (Setup.Content != null) EndPairing();
        Password.RevealPassword = false;
        UpdateReveal();
    }

    private void Advance(object? sender, Avalonia.Input.KeyEventArgs args)
    {
        if (args.Key != Avalonia.Input.Key.Enter) return;
        args.Handled = true;
        Factor.Code.Focus();
    }

    private async void Submit(object? sender, RoutedEventArgs args)
    {
        if (DataContext is not SignInViewModel model || model.Busy) return;
        var attempt = model.LoginAsync(Password.Text, Factor.Code.Text);
        ClearFields();
        await attempt;
    }

    /// <summary>Переносит пароль на страницу первой привязки без дополнительного окна.</summary>
    private void StartPairing(object? sender, RoutedEventArgs args)
    {
        if (DataContext is not SignInViewModel model || model.Busy || Setup.Content != null) return;
        model.Message = "";
        var pairing = new PairingView { DataContext = model, Cancelled = EndPairing };
        pairing.PairPassword.Text = Password.Text;
        ClearFields();
        LoginCard.IsVisible = false;
        Setup.IsVisible = true;
        Setup.Content = pairing;
        Shell.Animate(pairing);
    }

    /// <summary>Возвращает форму входа после отмены настройки.</summary>
    private void EndPairing()
    {
        Setup.Content = null;
        Setup.IsVisible = false;
        LoginCard.IsVisible = true;
        Password.Focus();
        Shell.Animate(LoginCard);
    }

    /// <summary>Очищает оба поля входа и выключает показ пароля.</summary>
    internal void ClearFields()
    {
        Password.RevealPassword = false;
        UpdateReveal();
        Password.Clear();
        Factor.Code.Clear();
    }

    /// <summary>Сохраняет ввод только на время проверки сертификата.</summary>
    protected override void OnUnloaded(RoutedEventArgs e)
    {
        if (!openingCertificate) ClearFields();
        base.OnUnloaded(e);
    }

}
