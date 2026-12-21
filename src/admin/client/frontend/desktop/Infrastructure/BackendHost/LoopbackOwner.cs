using System.Buffers.Binary;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace FinancialAdmin;

/// <summary>До отправки HTTP-заголовков проверяет принадлежность серверного сокета дереву запуска.</summary>
internal sealed class LoopbackOwner(SafeFileHandle job, ushort port) : ILoopbackOwner
{
    private int owner;
    public int ProcessId => Volatile.Read(ref owner);

    /// <summary>Разрешает повторные соединения только с тем же процессом внутри Job Object.</summary>
    public async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token)
    {
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, token).ConfigureAwait(false);
            int pid = FindServer(port, ((IPEndPoint)socket.LocalEndPoint!).Port);
            using var server = Process.GetProcessById(pid);
            if (!IsProcessInJob(server.SafeHandle, job, out bool member) || !member)
                throw new HttpRequestException();
            int previous = Interlocked.CompareExchange(ref owner, pid, 0);
            if (previous != 0 && previous != pid)
                throw new HttpRequestException();
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    /// <summary>Ищет обратную сторону установленного IPv4-соединения по обоим адресам и портам.</summary>
    private static int FindServer(int serverPort, int clientPort)
    {
        const uint insufficientBuffer = 122;
        const int ownerPidConnections = 4, established = 5, rowSize = 24;
        int size = 0;
        byte[] table = [];
        for (int attempt = 0; attempt < 5; attempt++)
        {
            uint error = GetExtendedTcpTable(table, ref size, false, (int)AddressFamily.InterNetwork, ownerPidConnections, 0);
            if (error == insufficientBuffer)
            {
                table = new byte[size + rowSize * 64];
                size = table.Length;
                continue;
            }
            if (error != 0) throw new Win32Exception((int)error);
            int count = BitConverter.ToInt32(table, 0);
            for (int index = 0; index < count; index++)
            {
                // MIB_TCPROW_OWNER_PID хранит адреса и порты в сетевом порядке байтов.
                var row = table.AsSpan(4 + index * rowSize, rowSize);
                if (BitConverter.ToInt32(row) == established &&
                    BinaryPrimitives.ReadUInt32BigEndian(row[4..]) == 0x7f000001 &&
                    BinaryPrimitives.ReadUInt16BigEndian(row[8..]) == serverPort &&
                    BinaryPrimitives.ReadUInt32BigEndian(row[12..]) == 0x7f000001 &&
                    BinaryPrimitives.ReadUInt16BigEndian(row[16..]) == clientPort)
                    return BitConverter.ToInt32(row[20..]);
            }
            break;
        }
        throw new HttpRequestException();
    }

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable([Out] byte[] table, ref int size, bool sort, int family, int type, int reserved);

    [DllImport("kernel32.dll")]
    private static extern bool IsProcessInJob(SafeProcessHandle process, SafeFileHandle job, out bool member);
}
