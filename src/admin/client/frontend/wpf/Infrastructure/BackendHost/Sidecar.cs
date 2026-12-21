using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

namespace FinancialAdmin;

/// <summary>Связывает время жизни sidecar и его дочерних процессов с окном клиента.</summary>
internal sealed class Sidecar : IDisposable
{
    private readonly SafeFileHandle job;
    private readonly Process process;
    private readonly string secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    /// <summary>Запускает только установленный рядом с клиентом файл в отдельном Windows Job Object.</summary>
    internal Sidecar()
    {
        job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
        try
        {
            var limits = new ExtendedLimits { Flags = KillOnJobClose };
            if (job.IsInvalid || !SetInformationJobObject(job, ExtendedLimitInformation, ref limits, Marshal.SizeOf<ExtendedLimits>()))
                throw new Win32Exception(Marshal.GetLastWin32Error());

            var executable = Path.Combine(AppContext.BaseDirectory, "backend", "FinancialAdmin.exe");
            if (!File.Exists(executable)
                || File.GetAttributes(Path.GetDirectoryName(executable)!).HasFlag(FileAttributes.ReparsePoint)
                || File.GetAttributes(executable).HasFlag(FileAttributes.ReparsePoint))
                throw new FileNotFoundException();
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
            start.Environment["FINANCIAL_ADMIN_APP_ID"] = App.ApplicationId;
            process = Process.Start(start) ?? throw new InvalidOperationException();
            if (!AssignProcessToJobObject(job, process.SafeHandle))
            {
                var error = new Win32Exception(Marshal.GetLastWin32Error());
                process.Kill(entireProcessTree: true);
                process.Dispose();
                throw error;
            }
            process.BeginErrorReadLine();
        }
        catch
        {
            job.Dispose();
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
            _ = process.StandardOutput.BaseStream.CopyToAsync(Stream.Null);
            var owner = new LoopbackOwner(job, port);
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
            process.WaitForExit(6000);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or Win32Exception) { }
        job.Dispose();
        process.Dispose();
    }

    private const int ExtendedLimitInformation = 9;
    private const uint KillOnJobClose = 0x2000;

    /// <summary>Описывает поля JOBOBJECT_EXTENDED_LIMIT_INFORMATION в порядке Win32 ABI.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct ExtendedLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public nuint MinimumWorkingSet, MaximumWorkingSet;
        public uint ActiveProcessLimit;
        public nuint Affinity;
        public uint PriorityClass, SchedulingClass;
        public ulong Reads, Writes, Other, ReadBytes, WriteBytes, OtherBytes;
        public nuint ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern SafeFileHandle CreateJobObjectW(IntPtr attributes, IntPtr name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(SafeFileHandle job, int type, ref ExtendedLimits limits, int length);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(SafeFileHandle job, SafeProcessHandle process);
}
