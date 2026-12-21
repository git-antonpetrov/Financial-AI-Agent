using static FinancialAdmin.Desktop.MonitoringReports;

namespace FinancialAdmin.Desktop;

/// <summary>Форматирует проверенный локальным API отчёт EnclaveReport для экрана.</summary>
internal sealed class EnclaveViewModel : ReportRows
{
    public EnclaveViewModel(MonitoringText text, EnclaveReport data) : base(text)
    {
        Hint = data.Active ? "Gramine Direct" : text.Missing;
        if (!data.Available) return;
        Services(data.Runtimes);
        if (data.Isolation is { } flags)
        {
            bool[] values = [flags.ReadOnly, !flags.Privileged, flags.NoNewPrivileges, flags.CapDropAll, flags.Seccomp];
            for (int i = 0; i < values.Length; ++i)
                Rows.Add(new(text.Flags[i], text.Flag(values[i]), Warning: !values[i]));
            Rows.Add(new(text.Manifest, text.Flag(flags.ManifestVerified), Warning: flags.ManifestVerified == false));
            if (flags.ManifestVerified == true)
            {
                if (flags.ManifestSha256 != null) Rows.Add(new("SHA-256", flags.ManifestSha256));
                Rows.Add(new(text.Allowed, string.Join("\n", flags.AllowedConnections ?? [])));
            }
        }
        if (data.LogsAvailable) Events(data.Events);
        else Rows.Add(new(text.Sections[3], text.LogsUnavailable));
    }
}
