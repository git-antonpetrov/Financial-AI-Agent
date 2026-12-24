using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;

namespace FinancialAdmin.Desktop;

/// <summary>Связывает представление SecondFactor с визуальным деревом и ограничивает ввод кода шестью цифрами.</summary>
internal sealed partial class SecondFactorView : UserControl
{
    public SecondFactorView()
    {
        InitializeComponent();
        _ = new OtpDigitsBinding(Otp);
    }

    internal TextBox Code => Otp;
}

/// <summary>Оставляет в поле 2FA только ASCII-цифры и безопасно обрабатывает вставку и стирание.</summary>
internal sealed class OtpDigitsBinding
{
    private const int MaxDigits = 6;
    private readonly TextBox box;
    private bool sanitizing;

    /// <summary>Подключает фильтр ввода, вставки и стирания к полю одноразового кода.</summary>
    public OtpDigitsBinding(TextBox box)
    {
        this.box = box;
        box.MaxLength = MaxDigits;
        box.AddHandler(InputElement.TextInputEvent, FilterTextInput, RoutingStrategies.Tunnel);
        box.AddHandler(InputElement.KeyDownEvent, OnKeyDown, RoutingStrategies.Tunnel);
        box.PastingFromClipboard += OnPastingFromClipboard;
        box.PropertyChanged += OnPropertyChanged;
        box.TextChanged += (_, _) => SanitizeText();
    }

    /// <summary>Пропускает только ввод ASCII-цифр в пределах шести символов с учётом выделения.</summary>
    private void FilterTextInput(object? sender, TextInputEventArgs args)
    {
        string? input = args.Text;
        if (string.IsNullOrEmpty(input) || !input.All(char.IsAsciiDigit))
        {
            args.Handled = true;
            return;
        }
        string current = box.Text ?? "";
        int selectedLength = Math.Abs(box.SelectionEnd - box.SelectionStart);
        if (current.Length - selectedLength + input.Length > MaxDigits)
            args.Handled = true;
    }

    /// <summary>Перехватывает вставку, чтобы буквы не попадали во внутренний буфер TextBox.</summary>
    private async void OnPastingFromClipboard(object? sender, EventArgs args)
    {
        if (args is RoutedEventArgs routed) routed.Handled = true;
        var clipboard = TopLevel.GetTopLevel(box)?.Clipboard;
        if (clipboard is null) return;
        string? text;
        try
        {
            text = await clipboard.TryGetTextAsync();
        }
        catch (Exception error) when (error is TimeoutException or InvalidOperationException)
        {
            return;
        }
        InsertDigits(text);
    }

    /// <summary>Стирает символ или выделение без опоры на рассинхронизированную каретку TextPresenter.</summary>
    private void OnKeyDown(object? sender, KeyEventArgs args)
    {
        if (args.Key is not (Key.Back or Key.Delete)) return;
        args.Handled = true;
        Delete(args.Key == Key.Back);
    }

    /// <summary>Синхронно очищает программно записанный текст при изменении свойства Text.</summary>
    private void OnPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs args)
    {
        if (args.Property == TextBox.TextProperty)
            SanitizeText();
    }

    /// <summary>Вставляет из буфера только цифры и сохраняет уже введённый код.</summary>
    private void InsertDigits(string? input)
    {
        if (string.IsNullOrEmpty(input)) return;
        string incoming = new(input.Where(char.IsAsciiDigit).ToArray());
        if (incoming.Length == 0) return;
        string current = DigitsOnly(box.Text);
        var (start, end) = SelectionRange(current.Length);
        string merged = current[..start] + incoming + current[end..];
        string digits = DigitsOnly(merged);
        sanitizing = true;
        try
        {
            box.Text = digits;
            SetCaret(Math.Min(start + incoming.Length, digits.Length));
        }
        finally
        {
            sanitizing = false;
        }
    }

    /// <summary>Удаляет выделенный фрагмент либо соседнюю цифру и удерживает каретку в границах текста.</summary>
    private void Delete(bool backspace)
    {
        string current = box.Text ?? "";
        var (start, end) = SelectionRange(current.Length);
        sanitizing = true;
        try
        {
            if (start != end)
            {
                box.Text = current[..start] + current[end..];
                SetCaret(start);
                return;
            }
            if (backspace)
            {
                if (start == 0) return;
                box.Text = current[..(start - 1)] + current[start..];
                SetCaret(start - 1);
                return;
            }
            if (start >= current.Length) return;
            box.Text = current[..start] + current[(start + 1)..];
            SetCaret(start);
        }
        finally
        {
            sanitizing = false;
        }
        SanitizeText();
    }

    /// <summary>Очищает вставленный, составленный IME или программно записанный текст до шести цифр.</summary>
    private void SanitizeText()
    {
        if (sanitizing || box.Text is not { } text) return;
        string digits = DigitsOnly(text);
        if (digits == text)
        {
            ClampCaret(digits.Length);
            return;
        }
        sanitizing = true;
        try
        {
            box.Text = digits;
            SetCaret(digits.Length);
        }
        finally
        {
            sanitizing = false;
        }
    }

    /// <summary>Возвращает только ASCII-цифры длиной не больше шести символов.</summary>
    private static string DigitsOnly(string? text) =>
        string.IsNullOrEmpty(text) ? "" : new(text.Where(char.IsAsciiDigit).Take(MaxDigits).ToArray());

    /// <summary>Возвращает упорядоченные границы выделения, ограниченные длиной текста.</summary>
    private (int Start, int End) SelectionRange(int length)
    {
        int start = Math.Clamp(Math.Min(box.SelectionStart, box.SelectionEnd), 0, length);
        int end = Math.Clamp(Math.Max(box.SelectionStart, box.SelectionEnd), 0, length);
        return (start, end);
    }

    /// <summary>Ставит каретку и выделение в допустимую позицию.</summary>
    private void SetCaret(int index)
    {
        int caret = Math.Clamp(index, 0, box.Text?.Length ?? 0);
        box.CaretIndex = caret;
        box.SelectionStart = caret;
        box.SelectionEnd = caret;
    }

    /// <summary>Возвращает каретку и выделение в границы текущего текста.</summary>
    private void ClampCaret(int length)
    {
        if (box.CaretIndex > length || box.SelectionStart > length || box.SelectionEnd > length
            || box.CaretIndex < 0 || box.SelectionStart < 0 || box.SelectionEnd < 0)
            SetCaret(Math.Clamp(box.CaretIndex, 0, length));
    }
}
