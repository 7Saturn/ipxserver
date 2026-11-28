// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace IpxServer.Federation;

/// <summary>
/// The thread of one partner: owns the TCP control connection to it.
///
/// States (see README.md, "Federation"):
/// <code>
///   Connecting -> Handshake -> Exchange (LINK_PARAMS) -> Established
///        ^                                                  |
///        |  backoff 5 s, doubled up to 300 s, +-20 %        | lost without BYE
///        +--------------------------------------------------+
///   BYE received -> Departed: no more dialling, only incoming connections
/// </code>
/// An incoming connection of this partner (authenticated by the
/// <see cref="Listener"/>) is taken over in every state. If a connection
/// exists already, the rule is: the new one replaces the old one (the
/// partner restarted or changed its address), unless both servers dialled
/// each other at about the same time. Then the connection opened by the
/// server with the smaller server ID (ordinal comparison) stays, on both
/// sides alike.
/// </summary>
internal sealed class PeerLink
{
    public const int HeartbeatIntervalMs = 5_000;
    public const int HeartbeatTimeoutMs = 15_000;
    public const int ConnectTimeoutMs = 10_000;
    public const int DnsTimeoutMs = 5_000;
    /// <summary>How long to wait for the partner's LINK_PARAMS after the handshake.</summary>
    public const int LinkParamsTimeoutMs = 20_000;
    public const int MinBackoffMs = 5_000;
    public const int MaxBackoffMs = 300_000;
    /// <summary>Nodes per FULL_SYNC frame (6 bytes each, below the frame limit).</summary>
    private const int SyncChunk = 8000;
    /// <summary>A connection younger than this, opened by us, counts as "dialled at the same time".</summary>
    private const int SimultaneousWindowMs = HeartbeatTimeoutMs;
    private const int PollStepMs = 200;

    private readonly PeerEntry _peer;
    private readonly FederationHub _hub;
    private readonly Log _log;
    private readonly ConcurrentQueue<LinkCommand> _commands = new();
    private readonly ConcurrentQueue<(FrameChannel Channel, Session Session)> _inbox = new();
    private readonly AutoResetEvent _signal = new(false);
    private Thread? _thread;
    private volatile bool _stopRequested;

    // Only touched by the thread itself:
    private FrameChannel? _channel;
    private Session? _session;
    private long _sessionId;
    private long _sessionStartTicks;
    private bool _departed;
    /// <summary>Whether the main loop was told about the current connection (LinkUp).</summary>
    private bool _linkUpPosted;
    private int _backoffMs = MinBackoffMs;
    private long _nextAttemptTicks;
    private bool _failureLogged;

    public string PeerId => _peer.ServerId;

    public PeerLink(PeerEntry peer, FederationHub hub, Log log)
    {
        _peer = peer;
        _hub = hub;
        _log = log;
    }

    public void Start()
    {
        _thread = new Thread(Run) { IsBackground = true, Name = $"peer {_peer.ServerId}" };
        _thread.Start();
    }

    public void RequestStop()
    {
        _stopRequested = true;
        _signal.Set();
    }

    public void Join(TimeSpan timeout) => _thread?.Join(timeout);

    /// <summary>Main loop: queues a command for this partner.</summary>
    public void Enqueue(LinkCommand command)
    {
        _commands.Enqueue(command);
        _signal.Set();
    }

    /// <summary>Listener: hands over an authenticated incoming connection of this partner.</summary>
    public void OfferInbound(FrameChannel channel, Session session)
    {
        _inbox.Enqueue((channel, session));
        _signal.Set();
    }

    // ------------------------------------------------------------------
    // The thread
    // ------------------------------------------------------------------

    private void Run()
    {
        try
        {
            while (!_stopRequested)
            {
                if (_channel == null) {
                    RunDisconnected();
                }
                else {
                    RunConnected();
                }
            }
            SayGoodbye();
        }
        catch (ProperExitException e)
        {
            // The log file is broken: that ends the whole program.
            _hub.ReportFatal(e);
        }
        catch (Exception e)
        {
            _hub.ReportFatal(new InvalidOperationException($"partner thread {_peer.ServerId} failed: {e}"));
        }
        finally
        {
            DropAllInbound();
        }
    }

    /// <summary>One step without connection: take an incoming one, dial, or wait.</summary>
    private void RunDisconnected()
    {
        if (_inbox.TryDequeue(out var inbound)) {
            Adopt(inbound.Channel, inbound.Session);
            return;
        }
        long now = Environment.TickCount64;
        if (!_departed && now >= _nextAttemptTicks) {
            Dial();
            return;
        }
        int wait = _departed ? 1000 : (int)Math.Clamp(_nextAttemptTicks - now, 0, 1000);
        _signal.WaitOne(wait);
    }

    /// <summary>One step with connection: incoming takeover, receive, commands, heartbeat.</summary>
    private void RunConnected()
    {
        CheckInbox();
        if (_channel == null) {
            return;
        }
        try
        {
            if (_channel.TryReceive(PollStepMs, out Frame frame)) {
                HandleFrame(frame);
                if (_channel == null) {
                    return;
                }
            }
            while (_commands.TryDequeue(out LinkCommand? command))
            {
                Execute(command);
                if (_channel == null) {
                    return;
                }
            }
            long now = Environment.TickCount64;
            if (now - _channel.LastReceivedTicks > HeartbeatTimeoutMs) {
                throw new LinkException($"nothing heard for {HeartbeatTimeoutMs / 1000} s");
            }
            if (now - _channel.LastSentTicks >= HeartbeatIntervalMs) {
                _channel.Send(MessageType.Heartbeat, []);
            }
        }
        catch (LinkException e)
        {
            Lost($"connection lost: {e.Message}", retry: true);
        }
    }

    /// <summary>Dials the partner and runs the handshake as initiator.</summary>
    private void Dial()
    {
        FrameChannel? channel = null;
        try
        {
            channel = Connect();
            Session session = Handshake.RunInitiator(channel, _hub.Settings.ServerId, _peer);
            // An incoming connection may have arrived in the meantime.
            if (_inbox.TryDequeue(out var inbound)) {
                if (IncomingWins(weInitiatedCurrent: true, currentAgeMs: 0)) {
                    channel.Dispose();
                    Adopt(inbound.Channel, inbound.Session);
                    return;
                }
                inbound.Channel.Dispose();
            }
            Adopt(channel, session);
        }
        catch (LinkException e)
        {
            channel?.Dispose();
            Failed($"connecting failed: {e.Message}");
        }
    }

    /// <summary>Resolves the partner's host anew and connects to it.</summary>
    private FrameChannel Connect()
    {
        IPAddress[] addresses = _peer.Address != null ? [_peer.Address] : Resolve(_peer.Host);
        if (addresses.Length == 0) {
            throw new LinkException($"{_peer.Host} cannot be resolved");
        }
        string lastError = "";
        foreach (IPAddress address in addresses)
        {
            var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp);
            try
            {
                Task connect = socket.ConnectAsync(new IPEndPoint(address, _peer.Port));
                if (!connect.Wait(ConnectTimeoutMs)) {
                    throw new LinkException("timeout");
                }
                return new FrameChannel(socket);
            }
            catch (Exception e) when (e is LinkException or SocketException or AggregateException)
            {
                socket.Dispose();
                lastError = $"{address}: {(e is AggregateException a ? a.InnerException?.Message : e.Message)}";
            }
        }
        throw new LinkException(lastError);
    }

    /// <summary>Resolves a host name, waiting at most <see cref="DnsTimeoutMs"/>.</summary>
    public static IPAddress[] Resolve(string host)
    {
        try
        {
            Task<IPAddress[]> lookup = Dns.GetHostAddressesAsync(host);
            return lookup.Wait(DnsTimeoutMs)
                ? lookup.Result.Select(address => address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address)
                               .Distinct().ToArray()
                : [];
        }
        catch (AggregateException)
        {
            return [];
        }
    }

    /// <summary>
    /// Takes a connection whose handshake succeeded: exchanges LINK_PARAMS and
    /// reports the link to the main loop.
    /// </summary>
    private void Adopt(FrameChannel channel, Session session)
    {
        if (_channel != null) {
            CloseCurrent("replaced by a new connection of the partner", unexpected: false);
        }
        _channel = channel;
        _linkUpPosted = false;
        _session = session;
        _sessionId++;
        _sessionStartTicks = Environment.TickCount64;
        _departed = false;
        // Commands for an earlier connection are of no use any more.
        _commands.Clear();
        try
        {
            ulong probeIdPeerUses = BinaryPrimitives.ReadUInt64BigEndian(Crypto.RandomBytes(8));
            channel.Send(MessageType.LinkParams,
                         new PayloadWriter().Bytes(_hub.Settings.NodePrefix)
                                            .Bytes(BitConverterBigEndian(probeIdPeerUses))
                                            .UInt16(_hub.UdpPort4)
                                            .UInt16(_hub.UdpPort6).ToArray());

            // Wait for the partner's LINK_PARAMS. Meanwhile another connection
            // of the partner may arrive (both dialled at the same time); the
            // takeover rule decides at once. Otherwise both sides could wait
            // for each other on two different connections.
            long deadline = Environment.TickCount64 + LinkParamsTimeoutMs;
            Frame frame;
            while (!channel.TryReceive(PollStepMs, out frame))
            {
                if (Environment.TickCount64 > deadline || _stopRequested) {
                    throw new LinkException("timeout waiting for LINK_PARAMS");
                }
                if (_inbox.TryDequeue(out var inbound)) {
                    if (IncomingWins(session.WeInitiated, currentAgeMs: 0)) {
                        channel.Dispose();
                        _channel = null;
                        _session = null;
                        Adopt(inbound.Channel, inbound.Session);
                        return;
                    }
                    inbound.Channel.Dispose();
                }
            }
            if (frame.Type == MessageType.Error) {
                throw new LinkException($"partner refused: {Handshake.DescribeError(frame.Payload)}");
            }
            if (frame.Type != MessageType.LinkParams) {
                throw new LinkException($"expected LINK_PARAMS, got {frame.Type}");
            }
            var reader = new PayloadReader(frame.Payload);
            byte[] peerPrefix = reader.Bytes(4);
            ulong probeIdWeUse = BinaryPrimitives.ReadUInt64BigEndian(reader.Bytes(8));
            int peerPort4 = reader.UInt16();
            int peerPort6 = reader.UInt16();
            reader.End();

            if (peerPrefix.AsSpan().SequenceEqual(_hub.Settings.NodePrefix)) {
                string text = $"node prefix {Convert.ToHexStringLower(peerPrefix)} is used by both servers";
                channel.Send(MessageType.Error, Handshake.ErrorPayload(ErrorCode.PrefixConflict, text));
                throw new PrefixConflictException(text);
            }

            _backoffMs = MinBackoffMs;
            _failureLogged = false;
            _log.Both(LogLevel.Notice,
                      $"[peer {_peer.ServerId}] connected ({(session.WeInitiated ? "outgoing" : "incoming")},"
                      + $" {channel.RemoteEndPoint}), node prefix {Convert.ToHexStringLower(peerPrefix)}");
            _hub.Post(new LinkUpEvent(_peer.ServerId, _sessionId, peerPrefix, probeIdPeerUses, probeIdWeUse,
                                      session.SessionKey, channel.RemoteEndPoint.Address, peerPort4, peerPort6));
            _linkUpPosted = true;
        }
        catch (PrefixConflictException e)
        {
            Lost($"link refused: {e.Message}. Set a different --node-prefix on one of the two servers.",
                 retry: true, maxBackoff: true, level: LogLevel.Err, unexpected: false);
        }
        catch (LinkException e)
        {
            Lost($"link setup failed: {e.Message}", retry: true);
        }
    }

    private static byte[] BitConverterBigEndian(ulong value)
    {
        byte[] bytes = new byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);
        return bytes;
    }

    /// <summary>Applies the takeover rules to an incoming connection while connected.</summary>
    private void CheckInbox()
    {
        while (_inbox.TryDequeue(out var inbound))
        {
            long age = Environment.TickCount64 - _sessionStartTicks;
            if (IncomingWins(_session!.WeInitiated, age)) {
                Adopt(inbound.Channel, inbound.Session);
            }
            else {
                // The partner will see its connection closed and keep ours.
                inbound.Channel.Dispose();
            }
            if (_channel == null) {
                return;
            }
        }
    }

    /// <summary>
    /// Decides whether an incoming connection replaces the current one (or the
    /// one being dialled). Simultaneous dialling: the connection opened by the
    /// smaller server ID stays. Otherwise: the newer connection wins.
    /// </summary>
    private bool IncomingWins(bool weInitiatedCurrent, long currentAgeMs)
    {
        bool simultaneous = weInitiatedCurrent && currentAgeMs < SimultaneousWindowMs;
        if (!simultaneous) {
            return true;
        }
        return string.CompareOrdinal(_peer.ServerId, _hub.Settings.ServerId) < 0;
    }

    /// <summary>Handles one message from the partner.</summary>
    private void HandleFrame(Frame frame)
    {
        var reader = new PayloadReader(frame.Payload);
        switch (frame.Type)
        {
            case MessageType.Heartbeat:
                reader.End();
                break;

            case MessageType.FullSync:
                {
                    bool replace = (reader.Byte() & 1) != 0;
                    int count = reader.UInt16();
                    var nodes = new List<string>(count);
                    for (int i = 0; i < count; i++)
                    {
                        nodes.Add(Convert.ToHexStringLower(reader.Bytes(6)));
                    }
                    reader.End();
                    _hub.Post(new RemoteSyncEvent(_peer.ServerId, _sessionId, replace, nodes));
                    break;
                }

            case MessageType.Reg:
                {
                    string node = Convert.ToHexStringLower(reader.Bytes(6));
                    reader.End();
                    _hub.Post(new RemoteRegEvent(_peer.ServerId, _sessionId, node));
                    break;
                }

            case MessageType.Unreg:
                {
                    string node = Convert.ToHexStringLower(reader.Bytes(6));
                    reader.End();
                    _hub.Post(new RemoteUnregEvent(_peer.ServerId, _sessionId, node));
                    break;
                }

            case MessageType.UdpLearned:
                {
                    int port = reader.UInt16();
                    byte[] address = reader.Bytes(reader.Byte());
                    reader.End();
                    _log.Syslog(LogLevel.Info,
                                $"[peer {_peer.ServerId}] partner receives our UDP packets from"
                                + $" {new IPEndPoint(new IPAddress(address), port)}");
                    _hub.Post(new PeerUdpStateEvent(_peer.ServerId, _sessionId, Learned: true));
                    break;
                }

            case MessageType.UdpLost:
                reader.End();
                _log.Syslog(LogLevel.Info, $"[peer {_peer.ServerId}] partner no longer receives our UDP packets");
                _hub.Post(new PeerUdpStateEvent(_peer.ServerId, _sessionId, Learned: false));
                break;

            case MessageType.Bye:
                {
                    var reason = (ByeReason)reader.Byte();
                    _departed = true;
                    Lost($"partner said goodbye ({reason}), waiting for it to come back", retry: false,
                         unexpected: false);
                    break;
                }

            case MessageType.Error:
                Lost($"partner reported an error: {Handshake.DescribeError(frame.Payload)}",
                     retry: true, maxBackoff: true, level: LogLevel.Err, unexpected: false);
                break;

            default:
                _channel?.Send(MessageType.Error, Handshake.ErrorPayload(ErrorCode.ProtocolViolation,
                                                                         $"unexpected message {frame.Type}"));
                Lost($"unexpected message {frame.Type}", retry: true);
                break;
        }
    }

    /// <summary>Sends what the main loop asked for.</summary>
    private void Execute(LinkCommand command)
    {
        if (command.SessionId != _sessionId || _channel == null) {
            return; // Meant for an earlier connection.
        }
        switch (command)
        {
            case SendRegCommand reg:
                _channel.Send(MessageType.Reg, Convert.FromHexString(reg.Node));
                break;
            case SendUnregCommand unreg:
                _channel.Send(MessageType.Unreg, Convert.FromHexString(unreg.Node));
                break;
            case SendFullSyncCommand sync:
                {
                    int offset = 0;
                    do
                    {
                        List<string> chunk = sync.Nodes.Skip(offset).Take(SyncChunk).ToList();
                        var writer = new PayloadWriter().Byte((byte)(offset == 0 ? 1 : 0)).UInt16(chunk.Count);
                        foreach (string node in chunk)
                        {
                            writer.Bytes(Convert.FromHexString(node));
                        }
                        _channel.Send(MessageType.FullSync, writer.ToArray());
                        offset += SyncChunk;
                    }
                    while (offset < sync.Nodes.Count);
                    break;
                }
            case SendUdpStateCommand udp:
                if (udp.Learned) {
                    byte[] address = udp.Observed!.Address.GetAddressBytes();
                    _channel.Send(MessageType.UdpLearned,
                                  new PayloadWriter().UInt16(udp.Observed.Port).Byte((byte)address.Length)
                                                     .Bytes(address).ToArray());
                }
                else {
                    _channel.Send(MessageType.UdpLost, []);
                }
                break;
            case RefuseCommand refuse:
                _channel.Send(MessageType.Error, Handshake.ErrorPayload(refuse.Code, refuse.Text));
                Lost($"link refused: {refuse.Text}", retry: true, maxBackoff: true, level: LogLevel.Err,
                     unexpected: false);
                break;
        }
    }

    // ------------------------------------------------------------------
    // Ending a connection
    // ------------------------------------------------------------------

    /// <summary>Closes the current connection and tells the main loop.</summary>
    private void CloseCurrent(string reason, bool unexpected)
    {
        if (_channel == null) {
            return;
        }
        _channel.Dispose();
        _channel = null;
        _session = null;
        if (_linkUpPosted) {
            _hub.Post(new LinkDownEvent(_peer.ServerId, _sessionId, reason, unexpected));
        }
        _linkUpPosted = false;
    }

    /// <summary>The connection ended (or could not be set up).</summary>
    private void Lost(string reason, bool retry, bool maxBackoff = false, LogLevel level = LogLevel.Notice,
                      bool unexpected = true)
    {
        if (_linkUpPosted && level > LogLevel.Err) {
            // The main loop logs "link down" with this reason.
            _log.Syslog(LogLevel.Info, $"[peer {_peer.ServerId}] {reason}");
        }
        else {
            _log.Both(level, $"[peer {_peer.ServerId}] {reason}");
        }
        CloseCurrent(reason, unexpected);
        if (retry) {
            if (maxBackoff) {
                _backoffMs = MaxBackoffMs;
            }
            ScheduleRetry();
        }
    }

    /// <summary>A connection attempt failed.</summary>
    private void Failed(string reason)
    {
        // The first failure is worth a line in the log file; the retries
        // only go to the syslog, or a partner which is down for a day would
        // fill the log file.
        if (_failureLogged) {
            _log.Syslog(LogLevel.Info, $"[peer {_peer.ServerId}] {reason}");
        }
        else {
            _log.Both(LogLevel.Notice, $"[peer {_peer.ServerId}] {reason} (retrying with growing delays)");
            _failureLogged = true;
        }
        ScheduleRetry();
    }

    private void ScheduleRetry()
    {
        // +-20 % jitter, so two servers do not keep dialling each other in step.
        double jitter = 0.8 + 0.4 * (Crypto.RandomBytes(1)[0] / 255.0);
        _nextAttemptTicks = Environment.TickCount64 + (long)(_backoffMs * jitter);
        _backoffMs = Math.Min(MaxBackoffMs, _backoffMs * 2);
    }

    /// <summary>On shutdown: BYE to the partner, then close.</summary>
    private void SayGoodbye()
    {
        if (_channel == null) {
            return;
        }
        try
        {
            _channel.Send(MessageType.Bye, [(byte)ByeReason.Shutdown]);
        }
        catch (LinkException)
        {
            // The partner will notice by the heartbeat.
        }
        _channel.Dispose();
        _channel = null;
    }

    private void DropAllInbound()
    {
        while (_inbox.TryDequeue(out var inbound))
        {
            inbound.Channel.Dispose();
        }
    }

    private sealed class PrefixConflictException(string message) : Exception(message);
}
