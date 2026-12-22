using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SecondFactor с визуальным деревом.</summary>
internal sealed partial class SecondFactorView : UserControl
{
    public SecondFactorView() => InitializeComponent();
    internal TextBox Code => Otp;

    private void FilterCode(object? sender, TextChangingEventArgs args)
    {
        if (sender is not TextBox { Text: { } text } box) return;
        string digits = new(text.Where(char.IsAsciiDigit).Take(6).ToArray());
        if (digits == text) return;
        box.Text = digits;
        box.CaretIndex = digits.Length;
    }
}
