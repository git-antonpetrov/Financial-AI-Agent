using Avalonia.Controls;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SecondFactor с визуальным деревом.</summary>
internal sealed partial class SecondFactorView : UserControl
{
    public SecondFactorView() => InitializeComponent();
    internal TextBox Code => Otp;
}
