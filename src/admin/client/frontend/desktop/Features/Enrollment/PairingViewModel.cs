using System.ComponentModel;
using System.Xml;
using System.Xml.Linq;
using Avalonia.Media;

namespace FinancialAdmin.Desktop;

/// <summary>Хранит параметры привязки только до отмены, отправки формы или ухода со страницы.</summary>
internal sealed class PairingViewModel(bool english) : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    public string Hint => DesktopText.For(english).PairHint;
    public string Cancel => DesktopText.For(english).Cancel;
    public string? Key { get; private set; }
    public Geometry? Qr { get; private set; }
    public bool Visible => !string.IsNullOrEmpty(Key);
    public bool HasImage => Qr != null;

    internal void Clear()
    {
        Key = null;
        Qr = null;
        PropertyChanged?.Invoke(this, new(null));
    }

    internal void Show(JsonElement result)
    {
        var secret = result.GetProperty("secret").GetString();
        if (string.IsNullOrWhiteSpace(secret)) throw new JsonException();
        if (result.TryGetProperty("qr_svg", out var svg) && svg.GetString() is { Length: > 0 and <= 512000 } text)
        {
            try
            {
                using var reader = XmlReader.Create(new StringReader(text),
                    new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
                var root = XElement.Load(reader);
                if (root.Element(root.Name.Namespace + "path")?.Attribute("d") is { } path)
                    Qr = Geometry.Parse(path.Value);
            }
            catch (Exception error) when (error is XmlException or FormatException or ArgumentException
                or OverflowException or InvalidOperationException)
            {
                Qr = null;
            }
        }
        Key = secret;
        PropertyChanged?.Invoke(this, new(null));
    }
}
