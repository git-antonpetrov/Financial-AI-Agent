using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Security.Cryptography;

namespace FinancialAdmin;

/// <summary>Связывает время жизни sidecar и его дочерних процессов с окном клиента.</summary>
internal sealed class Sidecar : IDisposable
{
    internal const string ApplicationId = "FinancialAI.Admin";
    private readonly WindowsJob? job;
    internal int ProcessId => process.Id;
    private readonly Process process;
    private readonly string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    /// <summary>Запускает только исполняемый файл из каталога установленного комплекта.</summary>
    internal Sidecar()
    {
        var directory = OperatingSystem.IsMacOS()
            ? Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "Resources"))
            : AppContext.BaseDirectory;
        var backend = Path.Combine(directory, "backend");
        var executable = Path.Combine(backend, OperatingSystem.IsWindows() ? "FinancialAdmin.exe" : "admin-backend");
        if (!File.Exists(executable) || new[] { directory, backend, executable }.Any(
            path => File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint)))
            throw new FileNotFoundException();
        if (OperatingSystem.IsWindows()) job = new WindowsJob();
        else if (!OperatingSystem.IsMacOS() && !OperatingSystem.IsLinux()) throw new PlatformNotSupportedException();
        try
        {
            var start = new ProcessStartInfo(executable, "--mode managed --port 0")
            {
                WorkingDirectory = AppContext.BaseDirectory,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            start.Environment["SIDECAR_IPC_SECRET"] = secret;
            start.Environment["PYTHONIOENCODING"] = "utf-8";
            if (job is not null) start.Environment["FINANCIAL_ADMIN_APP_ID"] = ApplicationId;
            else start.Environment["SIDECAR_VERIFY_PEER"] = "1";
            process = Process.Start(start) ?? throw new InvalidOperationException();
            try
            {
                job?.Attach(process);
                process.BeginErrorReadLine();
            }
            catch
            {
                try { process.Kill(entireProcessTree: true); }
                finally { process.Dispose(); }
                throw;
            }
        }
        catch
        {
            job?.Dispose();
            throw;
        }
    }

    /// <summary>Получает порт уже привязанного сокета через анонимный канал дочернего процесса.</summary>
    internal async Task<LocalApi> ConnectAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(60));
        const string prefix = "SIDECAR_PORT=";
        while (await process.StandardOutput.ReadLineAsync(timeout.Token) is { } line)
        {
            if (!line.StartsWith(prefix, StringComparison.Ordinal)) continue;
            if (!ushort.TryParse(line.AsSpan(prefix.Length), NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port == 0)
                throw new InvalidDataException();
            if (job is not null) _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            var owner = job?.Owner(port) ?? new UnixLoopbackOwner(process, port);
            var api = new LocalApi(port, secret, () => !process.HasExited, owner: owner);
            try
            {
                await api.NegotiateAsync(() => owner.ProcessId, timeout.Token);
                return api;
            }
            catch
            {
                api.Dispose();
                throw;
            }
        }
        throw new EndOfStreamException();
    }

    /// <summary>Завершает всё дерево процессов, включая дочерний интерпретатор PyInstaller.</summary>
    public void Dispose()
    {
        try
        {
            process.StandardInput.Close();
            if (!process.WaitForExit(6000) && job is null)
                process.Kill(entireProcessTree: true);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or Win32Exception) { }
        job?.Dispose();
        process.Dispose();
    }
}
