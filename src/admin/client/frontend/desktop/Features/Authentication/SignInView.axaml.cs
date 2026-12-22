using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SignIn с визуальным деревом.</summary>
internal sealed partial class SignInView : UserControl
{
    public SignInView() => InitializeComponent();

    internal Action? OpenEnrollment { get; init; }

    /// <summary>Маскирует введённый пароль перед открытием сертификата.</summary>
    private void Enroll(object? sender, RoutedEventArgs e)
    {
        Password.RevealPassword = false;
        UpdateReveal();
        OpenEnrollment?.Invoke();
    }

    protected override void OnLoaded(RoutedEventArgs e)
    {
        base.OnLoaded(e);
        Password.Focus();
    }

    private void TogglePassword(object? sender, RoutedEventArgs e)
    {
        Password.RevealPassword = !Password.RevealPassword;
        UpdateReveal();
        Password.Focus();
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

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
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

    /// <summary>Передаёт пароль в окно первой привязки и освобождает поля формы входа.</summary>
    private async void StartPairing(object? sender, RoutedEventArgs args)
    {
        if (DataContext is not SignInViewModel model || model.Busy || TopLevel.GetTopLevel(this) is not Window owner) return;
        model.Message = "";
        var dialog = new PairingView { DataContext = model, RequestedThemeVariant = owner.ActualThemeVariant };
        dialog.PairPassword.Text = Password.Text;
        ClearFields();
        using var lifetime = model.Token.Register(() => Avalonia.Threading.Dispatcher.UIThread.Post(() =>
        {
            if (dialog.IsVisible) dialog.Close();
        }));
        await dialog.ShowDialog(owner);
        if (DataContext == model) Password.Focus();
    }

    internal void ClearFields()
    {
        Password.RevealPassword = false;
        UpdateReveal();
        Password.Clear();
        Factor.Code.Clear();
    }

    protected override void OnUnloaded(RoutedEventArgs e)
    {
        ClearFields();
        base.OnUnloaded(e);
    }

}
