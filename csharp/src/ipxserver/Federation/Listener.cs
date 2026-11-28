// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Net;
using System.Net.Sockets;

namespace IpxServer.Federation;

/// <summary>
/// The accept thread: takes incoming TCP connections on the federation port
/// and runs each handshake in a short-lived thread of its own, so that a
/// connection which never says anything cannot block the others. An
/// authenticated connection is handed over to the thread of its partner.
///
/// Before a single MAC is computed, the claimed server ID must be in the
/// partner file and the connection must come from that partner's address:
/// the IP address itself, or for a host name, one of the addresses the name
/// resolves to (forward lookup, A and AAAA). Reverse DNS is not used: anyone
/// can set the PTR record of their own IP to any name. Strangers are refused
/// without a word, so they cannot find out which IDs exist.
/// </summary>
internal sealed class Listener : IDisposable
{
    /// <summary>At most this many handshakes run at the same time; more connections are closed at once.</summary>
    public const int MaxConcurrentHandshakes = 16;

    private readonly FederationHub _hub;
    private readonly Log _log;
    private readonly List<Socket> _sockets = new();
    private Thread? _thread;
    private volatile bool _stopRequested;
    private int _runningHandshakes;

    public int BoundPort4 { get; private set; }

    public int BoundPort6 { get; private set; }

    public Listener(FederationHub hub, Log log)
    {
        _hub = hub;
        _log = log;
    }

    /// <summary>Opens the listening sockets (one per IP version).</summary>
    /// <exception cref="ProperExitException">If a port cannot be opened.</exception>
    public void Open()
    {
        FederationSettings settings = _hub.Settings;
        if (settings.ListenIpv4) {
            Socket socket = OpenSocket(AddressFamily.InterNetwork, settings.FedPort);
            BoundPort4 = ((IPEndPoint)socket.LocalEndPoint!).Port;
        }
        if (settings.ListenIpv6 && Socket.OSSupportsIPv6) {
            Socket socket = OpenSocket(AddressFamily.InterNetworkV6, settings.FedPort);
            BoundPort6 = ((IPEndPoint)socket.LocalEndPoint!).Port;
        }
    }

    private Socket OpenSocket(AddressFamily family, int port)
    {
        bool isV6 = family == AddressFamily.InterNetworkV6;
        var socket = new Socket(family, SocketType.Stream, ProtocolType.Tcp);
        try
        {
            if (isV6) {
                socket.SetSocketOption(SocketOptionLevel.IPv6, SocketOptionName.IPv6Only, true);
            }
            socket.Bind(new IPEndPoint(isV6 ? IPAddress.IPv6Any : IPAddress.Any, port));
            socket.Listen(16);
            _sockets.Add(socket);
            return socket;
        }
        catch (SocketException e)
        {
            socket.Dispose();
            string message = $"Could not open TCP federation port {port} ({(isV6 ? "IPv6" : "IPv4")}): {e.Message}";
            _log.Syslog(LogLevel.Crit, message);
            throw new ProperExitException(ExitCode.SocketFault, message);
        }
    }

    public void Start()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = "federation accept" };
        _thread.Start();
    }

    public void Stop() => _stopRequested = true;

    public void Join(TimeSpan timeout) => _thread?.Join(timeout);

    private void Run()
    {
        try
        {
            var readable = new List<Socket>();
            while (!_stopRequested)
            {
                readable.Clear();
                readable.AddRange(_sockets);
                Socket.Select(readable, null, null, 500_000);
                foreach (Socket listening in readable)
                {
                    Socket accepted;
                    try
                    {
                        accepted = listening.Accept();
                    }
                    catch (SocketException)
                    {
                        continue;
                    }
                    if (Interlocked.Increment(ref _runningHandshakes) > MaxConcurrentHandshakes) {
                        Interlocked.Decrement(ref _runningHandshakes);
                        accepted.Dispose();
                        continue;
                    }
                    var thread = new Thread(() => RunHandshake(accepted))
                    {
                        IsBackground = true,
                        Name = "federation handshake",
                    };
                    thread.Start();
                }
            }
        }
        catch (ProperExitException e)
        {
            _hub.ReportFatal(e);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            if (!_stopRequested) {
                _hub.ReportFatal(new InvalidOperationException($"federation accept thread failed: {e.Message}"));
            }
        }
    }

    private void RunHandshake(Socket socket)
    {
        FrameChannel? channel = null;
        string from = socket.RemoteEndPoint?.ToString() ?? "?";
        try
        {
            channel = new FrameChannel(socket);
            from = channel.RemoteEndPoint.ToString();
            Session? session = Handshake.RunResponder(channel, _hub.Settings.ServerId, Lookup);
            if (session == null) {
                _log.Syslog(LogLevel.Info, $"[{from}] federation connection refused (unknown partner or address)");
                channel.Dispose();
                return;
            }
            PeerLink? link = _hub.FindLink(session.Peer.ServerId);
            if (link == null) {
                channel.Dispose();
                return;
            }
            link.OfferInbound(channel, session);
            channel = null; // Belongs to the partner thread now.
        }
        catch (LinkException e)
        {
            _log.Syslog(LogLevel.Info, $"[{from}] federation handshake failed: {e.Message}");
        }
        catch (ProperExitException e)
        {
            _hub.ReportFatal(e);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // The connection broke down during the handshake.
        }
        finally
        {
            channel?.Dispose();
            Interlocked.Decrement(ref _runningHandshakes);
        }
    }

    /// <summary>
    /// The pre-filter: is the claimed ID a partner, and does the connection
    /// come from its address?
    /// </summary>
    private PeerEntry? Lookup(string claimedId, IPAddress from)
    {
        PeerEntry? peer = _hub.Settings.Peers.FirstOrDefault(p => p.ServerId == claimedId);
        if (peer == null) {
            return null;
        }
        if (peer.Address != null) {
            return Normalize(peer.Address).Equals(from) ? peer : null;
        }
        // Dynamic addresses: the name may just have been updated, so a
        // mismatch gets one more, fresh lookup.
        for (int attempt = 0; attempt < 2; attempt++)
        {
            if (PeerLink.Resolve(peer.Host).Contains(from)) {
                return peer;
            }
        }
        return null;
    }

    private static IPAddress Normalize(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    public void Dispose()
    {
        foreach (Socket socket in _sockets)
        {
            socket.Dispose();
        }
        _sockets.Clear();
    }
}
