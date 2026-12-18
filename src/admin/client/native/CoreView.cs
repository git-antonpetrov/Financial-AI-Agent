using System.Windows.Controls.Primitives;

namespace FinancialAdmin;

public sealed partial class MainWindow
{
    /// <summary>Отображает отчёт процесса даже при отсутствии замеров Docker.</summary>
    private FrameworkElement CoreView(Report report)
    {
        var core = report.Core;
        var flags = report.Snapshot?.Enclave;
        var overview = new List<UIElement> { Row(
            Badge(core == null ? T("Ядро · нет данных", "Runtime · unavailable")
                : core.Healthy ? T("Ядро работает", "Runtime healthy") : T("Сбой ядра", "Runtime unhealthy"),
                core == null ? "Muted" : core.Healthy ? "Accent" : "Error"),
            Badge(flags?.Mode == "gramine-direct" ? "Gramine Direct" : T("Анклав · нет подтверждения", "Enclave · unconfirmed"),
                flags?.Mode == "gramine-direct" ? "Accent" : "Muted"),
            Badge(flags?.ManifestVerified switch
            {
                true => T("Манифест совпадает", "Manifest matches"),
                false => T("Манифест изменён", "Manifest mismatch"),
                _ => T("Манифест · нет данных", "Manifest · unavailable")
            }, flags?.ManifestVerified == false ? "Error" : "Muted")) };
        if (core != null)
        {
            overview.Add(LabelText(T("Запуск   ", "Started   ") + DashboardDate(core.StartedAt)
                + T("     ·     Отчёт   ", "     ·     Report   ") + DashboardDate(core.CheckedAt)
                + (core.AuthorizedApi ? T("     ·     API включён", "     ·     API enabled")
                    : T("     ·     API выключен", "     ·     API disabled")), 13, "Muted"));
            var grid = new UniformGrid { Columns = 3, Margin = new Thickness(-5, 6, -5, 6) };
            Add(T("Активные диалоги", "Active dialogs"), core.ActiveDialogs);
            Add(T("В работе", "Running tasks"), core.Running);
            Add(T("В очереди", "Queued tasks"), core.Queued);
            Add(T("Обработано с запуска", "Processed since start"), core.Processed);
            Add(T("Ошибки", "Errors"), core.Errors);
            Add(T("Среднее время", "Average duration"), Duration(core.AverageMs));
            overview.Add(grid);
            overview.Add(LabelText(T("Подграфы", "Subgraphs"), 17, bold: true));
            overview.Add(Card(ReportRows(core.Subgraphs.Select(graph =>
                DashboardRow(LabelText(SubgraphLabel(graph.Name), 15, bold: true), Row(
                    Badge(T($"Обработано   {graph.Processed}", $"Processed   {graph.Processed}")),
                    Badge(T($"Ошибки   {graph.Errors}", $"Errors   {graph.Errors}"), graph.Errors > 0 ? "Error" : "Muted"),
                    Badge(T("В среднем   ", "Average   ") + Duration(graph.AverageMs))))))));
            void Add(string label, object value)
            {
                var tile = Card(Stack(LabelText(label, 14, "Muted"), LabelText(value.ToString()!, 24)));
                tile.Margin = new Thickness(5);
                tile.Padding = new Thickness(16, 10, 16, 10);
                grid.Children.Add(tile);
            }
        }
        if (report.Snapshot != null) overview.Add(SummaryView(report.Snapshot, report));
        return Stack(overview.ToArray());

        string Duration(double? ms) => ms == null ? "—" : $"{ms:0.##} " + T("мс", "ms");
    }

    /// <summary>Оформляет имя подграфа для обзора, не меняя его идентификатор.</summary>
    private static string SubgraphLabel(string name) =>
        name.Equals("rag", StringComparison.OrdinalIgnoreCase) ? "RAG"
            : System.Globalization.CultureInfo.InvariantCulture.TextInfo.ToTitleCase(name);

}
