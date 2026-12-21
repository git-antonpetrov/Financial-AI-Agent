using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace FinancialAdmin;

/// <summary>Проверяет владельца соединения до передачи заголовка с секретом.</summary>
internal interface ILoopbackOwner
{
    int ProcessId { get; }
    ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token);
}

/// <summary>Подтверждает оба порта через анонимные каналы запущенного процесса.</summary>
internal sealed class UnixLoopbackOwner(Process process, ushort port) : ILoopbackOwner
{
    private readonly SemaphoreSlim channel = new(1, 1);
    public int ProcessId => process.Id;

    /// <summary>Отклоняет подключения без подтверждения, включая повторные запросы после смены сервера.</summary>
    public async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken token)
    {
        using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
        deadline.CancelAfter(TimeSpan.FromSeconds(10));
        var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            await socket.ConnectAsync(IPAddress.Loopback, port, deadline.Token).ConfigureAwait(false);
            var local = (IPEndPoint)socket.LocalEndPoint!;
            string query = FormattableString.Invariant($"{Guid.NewGuid():N} {local.Port}");
            await channel.WaitAsync(deadline.Token).ConfigureAwait(false);
            try
            {
                await process.StandardInput.WriteLineAsync(query.AsMemory(), deadline.Token).ConfigureAwait(false);
                while (await process.StandardOutput.ReadLineAsync(deadline.Token).ConfigureAwait(false) is { } reply)
                {
                    if (reply == $"OK {query}") return new NetworkStream(socket, ownsSocket: true);
                    if (reply == $"DENIED {query}") break;
                }
                throw new HttpRequestException();
            }
            finally { channel.Release(); }
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
