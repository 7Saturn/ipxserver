// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace IpxServer.Federation;

// ----------------------------------------------------------------------
// Events: partner threads -> main loop
// ----------------------------------------------------------------------

/// <summary>Something a partner thread reports to the main loop.</summary>
/// <param name="PeerId">Server ID of the partner.</param>
/// <param name="SessionId">Which connection of that partner it is about.
/// Events of an old connection are ignored by the main loop.</param>
internal abstract record LinkEvent(string PeerId, long SessionId);

/// <summary>Handshake and LINK_PARAMS exchange done: the link exists.</summary>
internal sealed record LinkUpEvent(
    string PeerId, long SessionId,
    byte[] PeerPrefix,
    ulong ProbeIdPeerUses,
    ulong ProbeIdWeUse,
    byte[] SessionKey,
    IPAddress RemoteAddress,
    int PeerUdpPort4,
    int PeerUdpPort6) : LinkEvent(PeerId, SessionId);

/// <summary>The link is gone (connection lost, closed, refused, BYE).</summary>
/// <param name="Unexpected">False if the link ended on purpose (BYE, refusal,
/// replaced by a newer connection), true if it broke down.</param>
internal sealed record LinkDownEvent(string PeerId, long SessionId, string Reason, bool Unexpected = true)
    : LinkEvent(PeerId, SessionId);

/// <summary>FULL_SYNC: the partner's clients (replacing everything known before if Replace).</summary>
internal sealed record RemoteSyncEvent(string PeerId, long SessionId, bool Replace, List<string> Nodes)
    : LinkEvent(PeerId, SessionId);

/// <summary>REG: a new client of the partner.</summary>
internal sealed record RemoteRegEvent(string PeerId, long SessionId, string Node)
    : LinkEvent(PeerId, SessionId);

/// <summary>UNREG: the partner removed one of its clients.</summary>
internal sealed record RemoteUnregEvent(string PeerId, long SessionId, string Node)
    : LinkEvent(PeerId, SessionId);

/// <summary>UDP_LEARNED / UDP_LOST: the partner has (no longer) learned our UDP end point.</summary>
internal sealed record PeerUdpStateEvent(string PeerId, long SessionId, bool Learned)
    : LinkEvent(PeerId, SessionId);

// ----------------------------------------------------------------------
// Commands: main loop -> partner thread
// ----------------------------------------------------------------------

/// <summary>Something the main loop asks a partner thread to send.</summary>
internal abstract record LinkCommand(long SessionId);

internal sealed record SendRegCommand(long SessionId, string Node) : LinkCommand(SessionId);

internal sealed record SendUnregCommand(long SessionId, string Node) : LinkCommand(SessionId);

internal sealed record SendFullSyncCommand(long SessionId, List<string> Nodes) : LinkCommand(SessionId);

internal sealed record SendUdpStateCommand(long SessionId, bool Learned, IPEndPoint? Observed)
    : LinkCommand(SessionId);

/// <summary>Refuse the link with an ERROR and close it.</summary>
internal sealed record RefuseCommand(long SessionId, ErrorCode Code, string Text) : LinkCommand(SessionId);

/// <summary>The settings of the federation, taken from the command line.</summary>
internal sealed record FederationSettings(
    string ServerId,
    byte[] NodePrefix,
    int FedPort,
    bool ListenIpv4,
    bool ListenIpv6,
    IReadOnlyList<PeerEntry> Peers);

/// <summary>
/// The federation's threads and the connection between them and the main
/// loop (see the thread design in README.md):
///
///   * The main loop (Server.Run) stays the only owner of all tables. It
///     never blocks, and all game traffic and probes go through its UDP
///     sockets only.
///   * One thread per partner (<see cref="PeerLink"/>) handles the TCP
///     control connection: connecting, handshake, heartbeat, reconnecting.
///     A hanging partner can only stall its own thread.
///   * The accept thread (<see cref="Listener"/>) takes incoming connections
///     and runs each handshake in a short-lived thread of its own.
///
/// The threads only exchange messages: partner threads put events into
/// <see cref="Events"/> and send a byte to the wake socket, which is part of
/// the main loop's Select() list, so the main loop reacts at once. The main
/// loop sends commands to a partner thread via <see cref="Send"/>.
/// </summary>
internal sealed class FederationHub : IDisposable
{
    private readonly Log _log;
    private readonly Dictionary<string, PeerLink> _links = new(StringComparer.Ordinal);
    private readonly Listener _listener;
    private readonly Socket _wakeReceiver;
    private readonly Socket _wakeSender;
    private readonly EndPoint _wakeEndPoint;
    private readonly Lock _wakeLock = new();
    private volatile Exception? _fatal;

    public FederationSettings Settings { get; }

    /// <summary>Events from the partner threads, drained by the main loop.</summary>
    public ConcurrentQueue<LinkEvent> Events { get; } = new();

    /// <summary>The socket the main loop adds to its Select() list.</summary>
    public Socket WakeSocket => _wakeReceiver;

    /// <summary>An exception which must end the program (e.g. log file broken), or null.</summary>
    public Exception? Fatal => _fatal;

    /// <summary>The UDP ports of this server, sent to partners in LINK_PARAMS.</summary>
    public int UdpPort4 { get; private set; }

    public int UdpPort6 { get; private set; }

    public FederationHub(FederationSettings settings, Log log)
    {
        Settings = settings;
        _log = log;

        // Wake-up channel: a UDP socket on the loopback interface which only
        // ever receives single bytes from the partner threads.
        _wakeReceiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _wakeReceiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        _wakeReceiver.Blocking = false;
        _wakeEndPoint = _wakeReceiver.LocalEndPoint!;
        _wakeSender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        _wakeSender.Blocking = false;

        foreach (PeerEntry peer in settings.Peers)
        {
            _links[peer.ServerId] = new PeerLink(peer, this, log);
        }
        _listener = new Listener(this, log);
    }

    /// <summary>
    /// Opens the TCP listening sockets. Must happen before the root
    /// privileges are dropped, as the federation port may be below 1024.
    /// </summary>
    public void OpenListeners() => _listener.Open();

    /// <summary>The ports actually bound (for the log and the tests).</summary>
    public int BoundFedPort4 => _listener.BoundPort4;

    public int BoundFedPort6 => _listener.BoundPort6;

    /// <summary>Starts all threads.</summary>
    public void Start(int udpPort4, int udpPort6)
    {
        UdpPort4 = udpPort4;
        UdpPort6 = udpPort6;
        foreach (PeerLink link in _links.Values)
        {
            link.Start();
        }
        _listener.Start();
    }

    public PeerLink? FindLink(string serverId) => _links.GetValueOrDefault(serverId);

    /// <summary>Called by the partner threads.</summary>
    public void Post(LinkEvent linkEvent)
    {
        Events.Enqueue(linkEvent);
        Wake();
    }

    /// <summary>Wakes the main loop up.</summary>
    public void Wake()
    {
        lock (_wakeLock)
        {
            try
            {
                _wakeSender.SendTo([1], _wakeEndPoint);
            }
            catch (SocketException)
            {
                // The buffer is full of wake-up bytes: the main loop will
                // wake up anyway.
            }
        }
    }

    /// <summary>Main loop: reads the pending wake-up bytes.</summary>
    public void DrainWakeSocket()
    {
        byte[] buffer = new byte[64];
        while (true)
        {
            try
            {
                if (_wakeReceiver.Receive(buffer) <= 0) {
                    return;
                }
            }
            catch (SocketException)
            {
                return;
            }
        }
    }

    /// <summary>Main loop: hands a command to a partner thread.</summary>
    public void Send(string peerId, LinkCommand command) => FindLink(peerId)?.Enqueue(command);

    /// <summary>Called by any thread which ran into an error that must end the program.</summary>
    public void ReportFatal(Exception exception)
    {
        _fatal ??= exception;
        Wake();
    }

    /// <summary>
    /// Says goodbye to all partners (BYE) and stops all threads, waiting at
    /// most <paramref name="timeout"/> in total.
    /// </summary>
    public void Shutdown(TimeSpan timeout)
    {
        _listener.Stop();
        foreach (PeerLink link in _links.Values)
        {
            link.RequestStop();
        }
        long deadline = Environment.TickCount64 + (long)timeout.TotalMilliseconds;
        foreach (PeerLink link in _links.Values)
        {
            link.Join(TimeSpan.FromMilliseconds(Math.Max(0, deadline - Environment.TickCount64)));
        }
        _listener.Join(TimeSpan.FromMilliseconds(Math.Max(0, deadline - Environment.TickCount64)));
    }

    public void Dispose()
    {
        _listener.Dispose();
        _wakeReceiver.Dispose();
        _wakeSender.Dispose();
    }
}
