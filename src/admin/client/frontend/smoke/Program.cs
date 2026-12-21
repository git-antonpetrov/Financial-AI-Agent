global using System.Text.Json;

using FinancialAdmin;

// Проверяет собранный комплект через тот же транспорт, что и рабочая станция.
using var host = new Sidecar();
using var api = await host.ConnectAsync();
await api.SnapshotAsync();
Console.WriteLine($"SIDECAR_PID={host.ProcessId}");
if (args is ["--hold"]) await Task.Delay(TimeSpan.FromMinutes(2));
