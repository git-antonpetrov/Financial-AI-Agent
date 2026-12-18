using System.Runtime.InteropServices;
using System.Windows.Input;
using System.Windows.Interop;

namespace FinancialAdmin;

/// <summary>Оформляет общие элементы рабочего места и модальные окна.</summary>
public sealed partial class MainWindow
{
    /// <summary>Выбирает надпись на текущем языке интерфейса.</summary>
    private string T(string ru, string en) => English ? en : ru;

    /// <summary>Получает общую кисть темы приложения.</summary>
    private static Brush Ink(string key) => (Brush)Application.Current.FindResource(key);

    /// <summary>Создаёт подпись с переносом длинных названий документов и сообщений.</summary>
    private static TextBlock LabelText(string text, double size = 14, string color = "Text", bool bold = false)
        => new()
        {
            Text = text,
            FontSize = size,
            FontWeight = bold ? FontWeights.SemiBold : FontWeights.Normal,
            Foreground = Ink(color),
            TextWrapping = TextWrapping.Wrap,
            VerticalAlignment = VerticalAlignment.Center
        };

    /// <summary>Формирует вертикальную группу без дополнительного поля перед первым элементом.</summary>
    private static StackPanel Stack(params UIElement[] items)
    {
        var panel = new StackPanel();
        foreach (var item in items)
        {
            if (panel.Children.Count != 0 && item is FrameworkElement el)
                el.Margin = el.Margin with { Top = el.Margin.Top + 12 };
            panel.Children.Add(item);
        }
        return panel;
    }

    /// <summary>Переносит действия на новую строку при нехватке ширины.</summary>
    private static WrapPanel Row(params UIElement[] items)
    {
        var panel = new WrapPanel { Margin = new Thickness(0, 0, -8, -8) };
        foreach (var item in items)
        {
            if (item is FrameworkElement el)
                el.Margin = el.Margin with { Right = el.Margin.Right + 8, Bottom = el.Margin.Bottom + 8 };
            panel.Children.Add(item);
        }
        return panel;
    }

    /// <summary>Выделяет отдельную группу данных фоном без теней.</summary>
    private static Border Card(UIElement child) => new()
    {
        Child = child, Padding = new Thickness(24), CornerRadius = new CornerRadius(8), Background = Ink("Panel")
    };

    /// <summary>Предотвращает повторные нажатия и исключает вывод содержимого исключений в UI.</summary>
    private static Button Btn(string text, Func<Task> action, bool primary = false)
    {
        var button = new Button { Content = text };
        if (primary)
        {
            button.Background = Ink("Accent");
            button.Foreground = Ink("Bg");
            button.FontWeight = FontWeights.SemiBold;
        }
        button.Click += async (_, _) =>
        {
            if (!button.IsEnabled) return;
            button.IsEnabled = false;
            try { await action(); }
            catch (Exception) when (button.Dispatcher.HasShutdownStarted) { }
            catch (Exception)
            {
                if (Window.GetWindow(button) is { IsVisible: true } owner)
                {
                    bool english = Application.Current.MainWindow is MainWindow { English: true };
                    MessageBox.Show(owner, english ? "Operation failed. Check the local service and try again."
                        : "Не удалось выполнить действие. Проверь локальный сервис и повтори попытку.",
                        "Finance AI", MessageBoxButton.OK, MessageBoxImage.Warning);
                }
            }
            finally { button.IsEnabled = true; }
        };
        return button;
    }

    /// <summary>Оформляет системный заголовок и шрифты одинаково во всех окнах.</summary>
    private static void StyleWindow(Window window)
    {
        window.Background = Ink("Bg");
        window.Foreground = Ink("Text");
        window.FontFamily = new FontFamily("Segoe UI");
        window.FontSize = 14;
        window.UseLayoutRounding = true;
        TextOptions.SetTextFormattingMode(window, TextFormattingMode.Display);
        window.SourceInitialized += (_, _) =>
        {
            const int useDarkMode = 20;
            int enabled = 1;
            DwmSetWindowAttribute(new WindowInteropHelper(window).Handle, useDarkMode, ref enabled, sizeof(int));
        };
    }

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);

    /// <summary>Привязывает диалог к активному окну и ограничивает высоту рабочей областью экрана.</summary>
    private Window Dialog(string title, FrameworkElement content, double width = 560)
    {
        var dialog = new Window
        {
            Owner = Application.Current.Windows.OfType<Window>().FirstOrDefault(w => w.IsActive) ?? this,
            WindowStartupLocation = WindowStartupLocation.CenterOwner,
            Title = title,
            Width = Math.Min(width, SystemParameters.WorkArea.Width),
            MaxHeight = SystemParameters.WorkArea.Height * 0.91,
            SizeToContent = SizeToContent.Height,
            ResizeMode = ResizeMode.NoResize,
            ShowInTaskbar = false,
            Content = new ScrollViewer
            {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Content = new Border { Padding = new Thickness(24), Child = content }
            }
        };
        StyleWindow(dialog);
        dialog.SizeChanged += (_, _) =>
        {
            if (dialog.Owner is not { } owner) return;
            double center = owner.WindowState == WindowState.Maximized
                ? SystemParameters.WorkArea.Height / 2
                : owner.Top + owner.ActualHeight / 2;
            dialog.Top = Math.Max(SystemParameters.WorkArea.Top, center - dialog.ActualHeight / 2);
        };
        dialog.PreviewKeyDown += (_, e) =>
        {
            if (e.Key == Key.Escape) dialog.Close();
        };
        return dialog;
    }
}
