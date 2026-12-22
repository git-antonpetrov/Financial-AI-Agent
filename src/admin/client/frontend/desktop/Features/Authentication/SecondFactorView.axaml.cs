using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SecondFactor с визуальным деревом и ограничивает ввод кода шестью цифрами.</summary>
internal sealed partial class SecondFactorView : UserControl
{
    private bool sanitizing;

    public SecondFactorView()
    {
        InitializeComponent();
        Otp.AddHandler(InputElement.TextInputEvent, FilterTextInput, RoutingStrategies.Tunnel);
        Otp.PropertyChanged += OnOtpPropertyChanged;
        Otp.TextChanged += (_, _) => SanitizeText(Otp);
    }

    internal TextBox Code => Otp;

    /// <summary>Пропускает только ввод ASCII-цифр в пределах шести символов с учётом выделения.</summary>
    private void FilterTextInput(object? sender, TextInputEventArgs args)
    {
        if (sender is not TextBox box) return;
        string? input = args.Text;
        if (string.IsNullOrEmpty(input) || !input.All(char.IsAsciiDigit))
        {
            args.Handled = true;
            return;
        }
        int currentLength = box.Text?.Length ?? 0;
        int selectedLength = Math.Abs(box.SelectionEnd - box.SelectionStart);
        if (currentLength - selectedLength + input.Length > 6)
            args.Handled = true;
    }

    /// <summary>Синхронно очищает программно записанный или вставленный текст при изменении свойства Text.</summary>
    private void OnOtpPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs args)
    {
        if (args.Property == TextBox.TextProperty && sender is TextBox box)
            SanitizeText(box);
    }

    /// <summary>Очищает вставленный или программно записанный текст до шести цифр без выхода индексов за границы.</summary>
    private void SanitizeText(TextBox box)
    {
        if (sanitizing || box.Text is not { } text) return;
        string digits = new(text.Where(char.IsAsciiDigit).Take(6).ToArray());
        if (digits == text) return;
        sanitizing = true;
        try
        {
            int caret = Math.Clamp(box.CaretIndex, 0, digits.Length);
            box.SelectionStart = caret;
            box.SelectionEnd = caret;
            box.Text = digits;
            box.CaretIndex = digits.Length;
            box.SelectionStart = digits.Length;
            box.SelectionEnd = digits.Length;
        }
        finally
        {
            sanitizing = false;
        }
    }
}
