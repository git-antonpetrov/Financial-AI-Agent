using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт EnclaveReport для экрана.</summary>
internal sealed class EnclaveViewModel : ReportRows
{
    public bool AllPassed { get; }
    public bool HasIssues { get; }

    public EnclaveViewModel(MonitoringText text, EnclaveReport data) : base(text)
    {
        Hint = data.Available ? "" : text.Missing;
        if (!data.Available) return;
        Services(data.Runtimes);
        if (data.Isolation is { } flags)
        {
            Rows.Add(new(text.Mode, data.Active ? "Gramine Direct" : text.Missing, text.ContainerSettings));
            bool[] values = [flags.ReadOnly, !flags.Privileged, flags.NoNewPrivileges, flags.CapDropAll, flags.Seccomp];
            AllPassed = data.Active && values.All(v => v) && flags.ManifestVerified == true;
            HasIssues = !AllPassed;
            for (int i = 0; i < values.Length; ++i)
                Rows.Add(new(text.Flags[i], text.Flag(values[i]), Warning: !values[i], Good: values[i]));
            Rows.Add(new(text.Manifest, text.Flag(flags.ManifestVerified), Warning: flags.ManifestVerified == false, Good: flags.ManifestVerified == true));
            if (flags.ManifestVerified == true)
            {
                if (flags.ManifestSha256 != null) Rows.Add(new("SHA-256", flags.ManifestSha256, SingleLine: true));
                Rows.Add(new(text.Allowed, string.Join("\n", flags.AllowedConnections ?? []), Framed: true));
            }
        }
        else
        {
            HasIssues = true;
            Rows.Add(new(text.Mode, text.Missing));
        }
        if (data.LogsAvailable) Events(data.Events);
        else Rows.Add(new(text.Sections[3], text.LogsUnavailable));
    }
}
