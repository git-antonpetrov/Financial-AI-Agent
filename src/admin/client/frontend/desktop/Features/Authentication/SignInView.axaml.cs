using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SignIn с визуальным деревом.</summary>
internal sealed partial class SignInView : UserControl
{
    public SignInView() => InitializeComponent();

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

    private async void StartPairing(object? sender, RoutedEventArgs args)
    {
        if (DataContext is not SignInViewModel model || model.Busy) return;
        var attempt = model.PairAsync(Password.Text);
        ClearFields();
        await attempt;
        Password.Focus();
    }

    internal void ClearFields()
    {
        Password.Clear();
        Factor.Code.Clear();
    }

    protected override void OnUnloaded(RoutedEventArgs e)
    {
        ClearFields();
        base.OnUnloaded(e);
    }

}
