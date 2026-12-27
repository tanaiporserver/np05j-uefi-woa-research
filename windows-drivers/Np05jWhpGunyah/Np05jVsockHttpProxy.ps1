<#
.SYNOPSIS
    NP05J Gunyah-WSL2 Localhost HTTP/HTTPS (CONNECT) Proxy for Guest AF_VSOCK Networking.
.DESCRIPTION
    Listens strictly on 127.0.0.1:<Port> (default 8118) so Alpine Linux guest tools
    (apk update / apk add / curl) forwarding over Gunyah virtio-vsock (CID=3 -> CID=2:8118)
    get full outbound HTTP/HTTPS internet access through Windows host DNS & networking.
.EXAMPLE
    .\Np05jVsockHttpProxy.ps1 -Port 8118
#>
param(
    [ValidateRange(1024, 65535)]
    [int]$Port = 8118,
    [switch]$Quiet
)

$ErrorActionPreference = 'Stop'

$proxyCs = @'
using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

public sealed class Np05jLocalHttpProxy : IDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new CancellationTokenSource();
    private readonly bool _verbose;

    public Np05jLocalHttpProxy(int port, bool verbose)
    {
        _listener = new TcpListener(IPAddress.Loopback, port);
        _verbose = verbose;
    }

    public void Start()
    {
        _listener.Start(64);
        Task.Run(() => AcceptLoopAsync(_cts.Token));
    }

    public void Stop()
    {
        try { _cts.Cancel(); } catch { }
        try { _listener.Stop(); } catch { }
    }

    public void Dispose()
    {
        Stop();
        _cts.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client = null;
            try
            {
                client = await _listener.AcceptTcpClientAsync().ConfigureAwait(false);
                client.NoDelay = true;
                var c = client;
                Task bg = Task.Run(() => HandleClientAsync(c, ct), ct);
                if (bg == null) { }
            }
            catch (ObjectDisposedException) { break; }
            catch (SocketException) { if (ct.IsCancellationRequested) break; }
            catch { if (client != null) try { client.Close(); } catch { } }
        }
    }

    private static async Task<byte[]> ReadHeadersAsync(NetworkStream ns, CancellationToken ct)
    {
        using (var ms = new MemoryStream())
        {
            byte[] b = new byte[1];
            int state = 0;
            while (ms.Length < 65536)
            {
                int n = await ns.ReadAsync(b, 0, 1, ct).ConfigureAwait(false);
                if (n <= 0) return ms.Length > 0 ? ms.ToArray() : null;
                byte ch = b[0];
                ms.WriteByte(ch);
                if ((state == 0 && ch == '\r') || (state == 2 && ch == '\r')) state++;
                else if ((state == 1 && ch == '\n') || (state == 3 && ch == '\n')) state++;
                else state = (ch == '\r') ? 1 : 0;
                if (state == 4) return ms.ToArray();
            }
            return null;
        }
    }

    private static async Task RelayAsync(TcpClient clientA, NetworkStream streamA, TcpClient clientB, NetworkStream streamB, CancellationToken ct)
    {
        var t1 = CopyHalfAsync(streamA, streamB, clientB.Client, ct);
        var t2 = CopyHalfAsync(streamB, streamA, clientA.Client, ct);
        await Task.WhenAll(t1, t2).ConfigureAwait(false);
    }

    private static async Task CopyHalfAsync(NetworkStream src, NetworkStream dst, Socket dstSock, CancellationToken ct)
    {
        byte[] buf = new byte[16384];
        try
        {
            while (!ct.IsCancellationRequested)
            {
                int n = await src.ReadAsync(buf, 0, buf.Length, ct).ConfigureAwait(false);
                if (n <= 0) break;
                await dst.WriteAsync(buf, 0, n, ct).ConfigureAwait(false);
            }
        }
        catch { }
        try { dstSock.Shutdown(SocketShutdown.Send); } catch { }
    }

    private async Task HandleClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            NetworkStream cStream = null;
            bool responseStarted = false;
            bool sendBadGateway = false;
            try
            {
                cStream = client.GetStream();
                byte[] hdrBytes = await ReadHeadersAsync(cStream, ct).ConfigureAwait(false);
                if (hdrBytes == null || hdrBytes.Length == 0) return;

                string hdrText = Encoding.ASCII.GetString(hdrBytes);
                int eol = hdrText.IndexOf("\r\n", StringComparison.Ordinal);
                if (eol <= 0) return;
                string reqLine = hdrText.Substring(0, eol);
                string[] parts = reqLine.Split(' ');
                if (parts.Length < 3) return;

                string method = parts[0];
                string target = parts[1];
                string version = parts[2];

                if (method.Equals("CONNECT", StringComparison.OrdinalIgnoreCase))
                {
                    int colon = target.LastIndexOf(':');
                    string host = (colon > 0) ? target.Substring(0, colon) : target;
                    int port = 443;
                    if (colon > 0) int.TryParse(target.Substring(colon + 1), out port);
                    if (host.StartsWith("[") && host.EndsWith("]")) host = host.Substring(1, host.Length - 2);

                    if (_verbose) Console.Error.WriteLine("[VSOCK-PROXY] CONNECT " + host + ":" + port);

                    using (var upstream = new TcpClient())
                    {
                        upstream.NoDelay = true;
                        await upstream.ConnectAsync(host, port).ConfigureAwait(false);
                        byte[] ok = Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
                        responseStarted = true;
                        await cStream.WriteAsync(ok, 0, ok.Length, ct).ConfigureAwait(false);
                        await RelayAsync(client, cStream, upstream, upstream.GetStream(), ct).ConfigureAwait(false);
                    }
                }
                else
                {
                    if (method.Equals("GET", StringComparison.OrdinalIgnoreCase) &&
                        (target.Equals("http://np05j.local/time", StringComparison.OrdinalIgnoreCase) ||
                         target.Equals("/_np05j_time", StringComparison.OrdinalIgnoreCase)))
                    {
                        long epoch = (long)(DateTime.UtcNow - new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc)).TotalSeconds;
                        string body = epoch.ToString() + "\n";
                        string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n" + body;
                        byte[] respBytes = Encoding.ASCII.GetBytes(resp);
                        responseStarted = true;
                        await cStream.WriteAsync(respBytes, 0, respBytes.Length, ct).ConfigureAwait(false);
                        return;
                    }

                    Uri uri;
                    if (!Uri.TryCreate(target, UriKind.Absolute, out uri))
                    {
                        byte[] bad = Encoding.ASCII.GetBytes("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
                        responseStarted = true;
                        await cStream.WriteAsync(bad, 0, bad.Length, ct).ConfigureAwait(false);
                        return;
                    }

                    string host = uri.Host;
                    int port = uri.Port;
                    if (_verbose) Console.Error.WriteLine("[VSOCK-PROXY] " + method + " " + uri.AbsoluteUri);

                    var sb = new StringBuilder();
                    sb.Append(method).Append(' ').Append(uri.PathAndQuery).Append(' ').Append(version).Append("\r\n");
                    string[] lines = hdrText.Substring(eol + 2).Split(new[] { "\r\n" }, StringSplitOptions.None);
                    bool sawHost = false;
                    foreach (string ln in lines)
                    {
                        if (ln.Length == 0) break;
                        if (ln.StartsWith("Proxy-Connection:", StringComparison.OrdinalIgnoreCase)) continue;
                        if (ln.StartsWith("Connection:", StringComparison.OrdinalIgnoreCase)) continue;
                        if (ln.StartsWith("Host:", StringComparison.OrdinalIgnoreCase)) sawHost = true;
                        sb.Append(ln).Append("\r\n");
                    }
                    if (!sawHost)
                    {
                        sb.Append("Host: ").Append(host);
                        if (!uri.IsDefaultPort) sb.Append(':').Append(port);
                        sb.Append("\r\n");
                    }
                    sb.Append("Connection: close\r\n\r\n");
                    byte[] fwdHdr = Encoding.ASCII.GetBytes(sb.ToString());

                    using (var upstream = new TcpClient())
                    {
                        upstream.NoDelay = true;
                        await upstream.ConnectAsync(host, port).ConfigureAwait(false);
                        var uStream = upstream.GetStream();
                        await uStream.WriteAsync(fwdHdr, 0, fwdHdr.Length, ct).ConfigureAwait(false);
                        responseStarted = true;
                        await RelayAsync(client, cStream, upstream, uStream, ct).ConfigureAwait(false);
                    }
                }
            }
            catch
            {
                if (!responseStarted && cStream != null)
                {
                    sendBadGateway = true;
                }
            }

            if (sendBadGateway)
            {
                try
                {
                    byte[] err = Encoding.ASCII.GetBytes("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
                    await cStream.WriteAsync(err, 0, err.Length, ct).ConfigureAwait(false);
                }
                catch { }
            }
        }
    }
}
'@

if (-not ('Np05jLocalHttpProxy' -as [type])) {
    Add-Type -TypeDefinition $proxyCs -Language CSharp
}

$proxy = New-Object Np05jLocalHttpProxy($Port, (-not $Quiet.IsPresent))
$proxy.Start()
Write-Host "[NP05J-PROXY] Listening on 127.0.0.1:$Port (HTTP + HTTPS CONNECT for Gunyah AF_VSOCK guest)"
try {
    while ($true) {
        Start-Sleep -Milliseconds 500
    }
} finally {
    $proxy.Dispose()
}
