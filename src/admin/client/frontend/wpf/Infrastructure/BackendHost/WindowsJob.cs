using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace FinancialAdmin;

/// <summary>Удерживает процессы комплекта в одном Windows Job Object.</summary>
internal sealed class WindowsJob : IDisposable
{
    private readonly SafeFileHandle job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);

    /// <summary>Требует завершения дерева при падении клиента.</summary>
    internal WindowsJob()
    {
        var limits = new ExtendedLimits { Flags = KillOnJobClose };
        if (job.IsInvalid || !SetInformationJobObject(job, ExtendedLimitInformation, ref limits, Marshal.SizeOf<ExtendedLimits>()))
        {
            var error = new Win32Exception(Marshal.GetLastWin32Error());
            Dispose();
            throw error;
        }
    }

    /// <summary>Связывает процесс с дескриптором группы.</summary>
    internal void Attach(Process process)
    {
        if (!AssignProcessToJobObject(job, process.SafeHandle))
            throw new Win32Exception(Marshal.GetLastWin32Error());
    }

    /// <summary>Ограничивает подключения процессами группы.</summary>
    internal ILoopbackOwner Owner(ushort port) => new LoopbackOwner(job, port);

    /// <summary>Закрывает дескриптор группы.</summary>
    public void Dispose() => job.Dispose();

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
