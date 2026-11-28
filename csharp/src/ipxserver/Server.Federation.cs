// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Net;
using System.Net.Sockets;
using IpxServer.Federation;

namespace IpxServer;

/// <summary>
/// The federation part of the main loop (see README.md, "Federation"). All
/// of this runs on the main loop's thread; the partner threads only deliver
/// events (<see cref="ProcessLinkEvent"/>) and receive commands.
///
/// Rules, in short:
///   * Every server is solely responsible for its own clients. It tells its
///     partners only about changes (REG, UNREG, FULL_SYNC), so that they
///     know which clients the other side has. Partners never time out
///     foreign clients themselves.
///   * No routing: packets from a partner are delivered to own clients only,
///     never to another partner. Loops are impossible by design.
///   * The UDP end point of a partner is learned from its authenticated
///     probes, never derived from the TCP connection (NAT may change ports).
/// </summary>
internal sealed partial class Server
{
    /// <summary>Probe interval before the partner confirmed our end point.</summary>
    internal const int ProbeIntervalFastMs = 1_000;

    /// <summary>Probe interval once the partner confirmed our end point.</summary>
    internal const int ProbeIntervalSlowMs = 30_000;

    /// <summary>No valid probe for this long: the partner is told UDP_LOST.</summary>
    internal const int ProbeLostAfterMs = 90_000;

    /// <summary>Dropped packets of a partner are logged at most this often.</summary>
    private const int RateLogIntervalMs = 60_000;

    private FederationHub? _federation;

    /// <summary>The links to partners, by their server ID.</summary>
    private readonly Dictionary<string, LinkState> _links = new(StringComparer.Ordinal);

    /// <summary>Links by the UDP end point learned from their probes.</summary>
    private readonly Dictionary<IPEndPoint, LinkState> _linkByEndPoint = new();

    /// <summary>Links by the probe ID we told the partner to use.</summary>
    private readonly Dictionary<ulong, LinkState> _linkByProbeId = new();

    /// <summary>Links by the partner's node prefix (8 hex digits).</summary>
    private readonly Dictionary<string, LinkState> _linkByPrefix = new(StringComparer.Ordinal);

    /// <summary>Which links broke down recently, and when (for the connectivity hint).</summary>
    private readonly Dictionary<string, long> _recentLinkLosses = new(StringComparer.Ordinal);

    /// <summary>Monotonic clock in milliseconds. Tests may replace it.</summary>
    internal Func<long> MonotonicMs { get; set; } = () => Environment.TickCount64;

    /// <summary>Number of links (for tests).</summary>
    internal int LinkCount => _links.Count;

    /// <summary>The partner's clients as known on this server (for tests).</summary>
    internal IReadOnlyCollection<string> RemoteNodesOf(string peerId) =>
        _links.TryGetValue(peerId, out LinkState? link) ? link.RemoteNodes : [];

    /// <summary>Is the link to this partner ready for game traffic (for tests)?</summary>
    internal bool IsLinkActive(string peerId) => _links.TryGetValue(peerId, out LinkState? link) && link.IsActive;

    /// <summary>Connects the main loop with the federation threads.</summary>
    public void AttachFederation(FederationHub federation) => _federation = federation;

    /// <summary>The state of one link, owned by the main loop.</summary>
    private sealed class LinkState
    {
        public required string PeerId { get; init; }
        public required long SessionId { get; init; }
        public required string PrefixHex { get; init; }
        public required byte[] Prefix { get; init; }
        /// <summary>The partner sends its probes with this ID (we assigned it).</summary>
        public required ulong ProbeIdPeerUses { get; init; }
        /// <summary>Our probes carry this ID (the partner assigned it).</summary>
        public required ulong ProbeIdWeUse { get; init; }
        public required byte[] ReceiveKey { get; init; }
        public required byte[] SendKey { get; init; }
        public required IPAddress RemoteAddress { get; init; }
        public required int PeerUdpPort4 { get; init; }
        public required int PeerUdpPort6 { get; init; }

        public ulong SendCounter;
        public ulong LastReceivedCounter;
        public long LastProbeSentMs = long.MinValue / 2;
        public long LastValidProbeMs;
        public bool LostReported;
        public bool ProbeTargetMissingLogged;

        /// <summary>The partner's UDP end point, learned from its probes.</summary>
        public IPEndPoint? EndPoint;

        /// <summary>The partner confirmed that it has learned our end point.</summary>
        public bool PeerLearnedUs;

        public readonly HashSet<string> RemoteNodes = new(StringComparer.Ordinal);
        public bool NodeLimitLogged;
        public bool ForeignPrefixLogged;

        public double RateTokens;
        public long RateRefillMs;
        public long DroppedByRate;
        public long LastRateLogMs = long.MinValue / 2;

        public readonly Reassembler Reassembler = new();
        public ushort NextFragmentId;

        /// <summary>Game traffic flows only when both sides learned each other's end point.</summary>
        public bool IsActive => EndPoint != null && PeerLearnedUs;

        /// <summary>Where our probes go: the partner's address and its UDP port of that IP version.</summary>
        public IPEndPoint? ProbeTarget
        {
            get
            {
                int port = RemoteAddress.AddressFamily == AddressFamily.InterNetworkV6 ? PeerUdpPort6 : PeerUdpPort4;
                return port == 0 ? null : new IPEndPoint(RemoteAddress, port);
            }
        }
    }

    // ------------------------------------------------------------------
    // Main loop hooks
    // ------------------------------------------------------------------

    /// <summary>Called in every round of the main loop (and by tests).</summary>
    internal void ProcessFederation()
    {
        if (_federation != null) {
            if (_federation.Fatal is Exception fatal) {
                if (fatal is ProperExitException exit) {
                    throw exit;
                }
                throw new InvalidOperationException("federation failed", fatal);
            }
            while (_federation.Events.TryDequeue(out LinkEvent? linkEvent))
            {
                ProcessLinkEvent(linkEvent);
            }
        }
        long now = MonotonicMs();
        foreach (LinkState link in _links.Values)
        {
            SendProbeIfDue(link, now);
            if (link.EndPoint != null && !link.LostReported && now - link.LastValidProbeMs > ProbeLostAfterMs) {
                link.LostReported = true;
                _log.Both(LogLevel.Notice,
                          $"[peer {link.PeerId}] no valid probe for {ProbeLostAfterMs / 1000} s, UDP path seems broken");
                _federation?.Send(link.PeerId, new SendUdpStateCommand(link.SessionId, Learned: false, Observed: null));
            }
        }
    }

    /// <summary>Handles an event of a partner thread (tests call it directly).</summary>
    internal void ProcessLinkEvent(LinkEvent linkEvent)
    {
        if (linkEvent is LinkUpEvent up) {
            LinkUp(up);
            return;
        }
        if (!_links.TryGetValue(linkEvent.PeerId, out LinkState? link) || link.SessionId != linkEvent.SessionId) {
            return; // About a connection which is gone already.
        }
        switch (linkEvent)
        {
            case LinkDownEvent down:
                RemoveLink(link, down.Reason, down.Unexpected);
                break;
            case RemoteSyncEvent sync:
                if (sync.Replace) {
                    link.RemoteNodes.Clear();
                }
                foreach (string node in sync.Nodes)
                {
                    AddRemoteNode(link, node);
                }
                _log.Syslog(LogLevel.Info, $"[peer {link.PeerId}] knows {link.RemoteNodes.Count} client(s) of the partner");
                break;
            case RemoteRegEvent reg:
                AddRemoteNode(link, reg.Node);
                break;
            case RemoteUnregEvent unreg:
                link.RemoteNodes.Remove(unreg.Node);
                break;
            case PeerUdpStateEvent udp:
                bool wasActive = link.IsActive;
                link.PeerLearnedUs = udp.Learned;
                LogActivity(link, wasActive);
                break;
        }
    }

    private void LinkUp(LinkUpEvent up)
    {
        if (_links.TryGetValue(up.PeerId, out LinkState? old)) {
            RemoveLink(old, "replaced by a new connection", unexpected: false);
        }
        string prefixHex = Convert.ToHexStringLower(up.PeerPrefix);
        string? conflict = prefixHex == _nodePrefixHex
            ? "this server"
            : _linkByPrefix.TryGetValue(prefixHex, out LinkState? other) ? $"partner {other.PeerId}" : null;
        if (conflict != null) {
            string text = $"node prefix {prefixHex} of {up.PeerId} is used by {conflict} as well";
            _log.Both(LogLevel.Err, $"[peer {up.PeerId}] link refused: {text}");
            _federation?.Send(up.PeerId, new RefuseCommand(up.SessionId, ErrorCode.PrefixConflict, text));
            return;
        }

        string ownId = _federation?.Settings.ServerId ?? "";
        var link = new LinkState
        {
            PeerId = up.PeerId,
            SessionId = up.SessionId,
            PrefixHex = prefixHex,
            Prefix = up.PeerPrefix,
            ProbeIdPeerUses = up.ProbeIdPeerUses,
            ProbeIdWeUse = up.ProbeIdWeUse,
            ReceiveKey = Handshake.ProbeKey(up.SessionKey, up.PeerId),
            SendKey = Handshake.ProbeKey(up.SessionKey, ownId),
            RemoteAddress = up.RemoteAddress,
            PeerUdpPort4 = up.PeerUdpPort4,
            PeerUdpPort6 = up.PeerUdpPort6,
            RateTokens = _opts.PeerMaxRate,
            RateRefillMs = MonotonicMs(),
        };
        _links[link.PeerId] = link;
        _linkByProbeId[link.ProbeIdPeerUses] = link;
        _linkByPrefix[link.PrefixHex] = link;

        // Tell the partner about all our clients.
        _federation?.Send(link.PeerId, new SendFullSyncCommand(link.SessionId, _nodeIndex.Keys.ToList()));
        SendProbeIfDue(link, MonotonicMs());
    }

    private void RemoveLink(LinkState link, string reason, bool unexpected)
    {
        _links.Remove(link.PeerId);
        _linkByProbeId.Remove(link.ProbeIdPeerUses);
        _linkByPrefix.Remove(link.PrefixHex);
        if (link.EndPoint != null) {
            _linkByEndPoint.Remove(link.EndPoint);
        }
        _log.Both(LogLevel.Notice,
                  $"[peer {link.PeerId}] link down ({reason}), {link.RemoteNodes.Count} client(s) of the partner"
                  + " are no longer reachable");

        // Several partners lost unexpectedly within a heartbeat timeout, and
        // none left: the problem is most likely our own connection. (A hint
        // for the operator, nothing more.)
        if (!unexpected) {
            return;
        }
        long now = MonotonicMs();
        _recentLinkLosses[link.PeerId] = now;
        foreach (string peer in _recentLinkLosses.Where(e => now - e.Value > PeerLink.HeartbeatTimeoutMs)
                                                 .Select(e => e.Key).ToList())
        {
            _recentLinkLosses.Remove(peer);
        }
        if (_links.Count == 0 && _recentLinkLosses.Count >= 2) {
            _log.Both(LogLevel.Warning,
                      $"All {_recentLinkLosses.Count} partner links went down within {PeerLink.HeartbeatTimeoutMs / 1000} s."
                      + " This server's own network connection may be the problem.");
            _recentLinkLosses.Clear();
        }
    }

    private void AddRemoteNode(LinkState link, string node)
    {
        if (!node.StartsWith(link.PrefixHex, StringComparison.Ordinal)) {
            // A partner may only announce its own clients.
            if (!link.ForeignPrefixLogged) {
                link.ForeignPrefixLogged = true;
                _log.Both(LogLevel.Warning,
                          $"[peer {link.PeerId}] announced client {FormatNode(node)} with a foreign prefix, ignored");
            }
            return;
        }
        if (_opts.PeerMaxNodes > 0 && link.RemoteNodes.Count >= _opts.PeerMaxNodes && !link.RemoteNodes.Contains(node)) {
            if (!link.NodeLimitLogged) {
                link.NodeLimitLogged = true;
                _log.Both(LogLevel.Warning,
                          $"[peer {link.PeerId}] announces more than {_opts.PeerMaxNodes} clients"
                          + " (--peer-max-nodes); the others are ignored and invisible to our clients");
            }
            return;
        }
        link.RemoteNodes.Add(node);
    }

    private void LogActivity(LinkState link, bool wasActive)
    {
        if (link.IsActive && !wasActive) {
            _log.Both(LogLevel.Notice, $"[peer {link.PeerId}] UDP path established, game traffic flows");
        }
        else if (!link.IsActive && wasActive) {
            _log.Both(LogLevel.Notice, $"[peer {link.PeerId}] UDP path interrupted, waiting for probes");
        }
    }

    // ------------------------------------------------------------------
    // Probes
    // ------------------------------------------------------------------

    private void SendProbeIfDue(LinkState link, long now)
    {
        int interval = link.PeerLearnedUs ? ProbeIntervalSlowMs : ProbeIntervalFastMs;
        if (now - link.LastProbeSentMs < interval) {
            return;
        }
        link.LastProbeSentMs = now;
        IPEndPoint? target = link.ProbeTarget;
        if (target == null) {
            if (!link.ProbeTargetMissingLogged) {
                link.ProbeTargetMissingLogged = true;
                string version = link.RemoteAddress.AddressFamily == AddressFamily.InterNetworkV6 ? "IPv6" : "IPv4";
                _log.Both(LogLevel.Warning,
                          $"[peer {link.PeerId}] has no UDP port for {version}, the IP version of the link;"
                          + " no game traffic is possible");
            }
            return;
        }
        link.SendCounter++;
        byte[] probe = LinkPackets.BuildProbe(_nodePrefix, link.ProbeIdWeUse, link.SendCounter, link.SendKey);
        SendRaw(probe, target, $"peer {link.PeerId}");
    }

    /// <summary>A probe or fragment arrived (network number "IPXR").</summary>
    private void HandleLinkPacket(IPEndPoint src, ReadOnlySpan<byte> packet)
    {
        switch (LinkPackets.KindOf(packet))
        {
            case LinkPackets.KindProbe:
                HandleProbe(src, packet);
                break;
            case LinkPackets.KindFragment:
                // Fragments only count from a partner's learned end point.
                if (_linkByEndPoint.TryGetValue(src, out LinkState? link)
                    && LinkPackets.TryParseFragment(packet, out ushort id, out int part, out int parts,
                                                     out ReadOnlySpan<byte> data)) {
                    byte[]? whole = link.Reassembler.Add(id, part, parts, data, MonotonicMs());
                    if (whole != null) {
                        HandleRelayPacket(link, src, whole, viaIpv6: false);
                    }
                }
                break;
        }
    }

    private void HandleProbe(IPEndPoint src, ReadOnlySpan<byte> packet)
    {
        if (!LinkPackets.TryParseProbe(packet, out ulong probeId, out ulong counter, out ReadOnlySpan<byte> mac)
            || !_linkByProbeId.TryGetValue(probeId, out LinkState? link)) {
            return;
        }
        byte[] expected = LinkPackets.ProbeMac(link.ReceiveKey, probeId, counter);
        if (!Crypto.FixedTimeEquals(expected, mac) || counter <= link.LastReceivedCounter) {
            return; // Forged or replayed.
        }
        link.LastReceivedCounter = counter;
        link.LastValidProbeMs = MonotonicMs();
        bool wasActive = link.IsActive;
        bool changed = link.EndPoint == null || !link.EndPoint.Equals(src);
        if (changed || link.LostReported) {
            if (link.EndPoint != null) {
                _linkByEndPoint.Remove(link.EndPoint);
            }
            link.EndPoint = new IPEndPoint(src.Address, src.Port);
            _linkByEndPoint[link.EndPoint] = link;
            link.LostReported = false;
            _log.Syslog(LogLevel.Info, $"[peer {link.PeerId}] UDP end point of the partner: {link.EndPoint}");
            _federation?.Send(link.PeerId, new SendUdpStateCommand(link.SessionId, Learned: true, link.EndPoint));
        }
        LogActivity(link, wasActive);
    }

    // ------------------------------------------------------------------
    // Relaying
    // ------------------------------------------------------------------

    /// <summary>
    /// A packet from a partner. It is delivered to own clients only, never to
    /// another partner and never answered.
    /// </summary>
    private void HandleRelayPacket(LinkState link, IPEndPoint src, ReadOnlySpan<byte> packet, bool viaIpv6)
    {
        string srcaddr = src.Address.ToString();
        IpxDatagram? dgrm = IpxDecode(srcaddr, packet, viaIpv6);
        if (dgrm == null) {
            return;
        }
        if (!TakeRateToken(link)) {
            return;
        }
        // The sender must be a client the partner announced.
        if (!dgrm.Src.Node.StartsWith(link.PrefixHex, StringComparison.Ordinal)
            || !link.RemoteNodes.Contains(dgrm.Src.Node)) {
            _log.Syslog(LogLevel.Debug, $"[peer {link.PeerId}] packet from unknown node {FormatNode(dgrm.Src.Node)} dropped");
            return;
        }
        _log.Syslog(LogLevel.Debug, $"[peer {link.PeerId}] relay {FormatNode(dgrm.Src.Node)} > {FormatNode(dgrm.Dst.Node)}");

        if (dgrm.Dst.Node == Ipx.BroadcastNode) {
            foreach (string identifier in _clients.Keys.ToList())
            {
                SockSend(packet, identifier);
            }
        }
        else if (_nodeIndex.TryGetValue(dgrm.Dst.Node, out string? identifier)) {
            SockSend(packet, identifier);
        }
    }

    /// <summary>The token bucket of --peer-max-rate. False if the packet must be dropped.</summary>
    private bool TakeRateToken(LinkState link)
    {
        int rate = _opts.PeerMaxRate;
        if (rate <= 0) {
            return true;
        }
        long now = MonotonicMs();
        link.RateTokens = Math.Min(rate, link.RateTokens + (now - link.RateRefillMs) * rate / 1000.0);
        link.RateRefillMs = now;
        if (link.RateTokens >= 1) {
            link.RateTokens -= 1;
            return true;
        }
        link.DroppedByRate++;
        if (now - link.LastRateLogMs >= RateLogIntervalMs) {
            link.LastRateLogMs = now;
            _log.Both(LogLevel.Warning,
                      $"[peer {link.PeerId}] more than {rate} packets/s (--peer-max-rate),"
                      + $" {link.DroppedByRate} packet(s) dropped so far");
        }
        return false;
    }

    /// <summary>
    /// Forwards a packet of one of our own clients to the partners: a
    /// broadcast to every active link, a directed packet to the one partner
    /// whose prefix it carries (if that partner announced the node).
    /// </summary>
    private void ForwardToPartners(IpxDatagram dgrm, ReadOnlySpan<byte> packet)
    {
        if (_links.Count == 0) {
            return;
        }
        if (dgrm.Dst.Node == Ipx.BroadcastNode) {
            foreach (LinkState link in _links.Values)
            {
                if (link.IsActive) {
                    SendToLink(link, packet);
                }
            }
            return;
        }
        if (_linkByPrefix.TryGetValue(dgrm.Dst.Node[..8], out LinkState? target)
            && target.IsActive && target.RemoteNodes.Contains(dgrm.Dst.Node)) {
            SendToLink(target, packet);
        }
    }

    /// <summary>
    /// Sends a relay packet to a partner. On an IPv6 link a packet bigger
    /// than 1232 bytes is split into two fragments first, so that IPv6
    /// fragmentation never happens (see Ipx.MaxPayloadSizeIpv6).
    /// </summary>
    private void SendToLink(LinkState link, ReadOnlySpan<byte> packet)
    {
        IPEndPoint target = link.EndPoint!;
        if (target.AddressFamily == AddressFamily.InterNetworkV6 && packet.Length > Ipx.MaxPayloadSizeIpv6) {
            foreach (byte[] fragment in LinkPackets.Split(packet, _nodePrefix, link.NextFragmentId++))
            {
                SendRaw(fragment, target, $"peer {link.PeerId}");
            }
            return;
        }
        SendRaw(packet, target, $"peer {link.PeerId}");
    }

    /// <summary>Sends a UDP packet to a partner via the socket of its IP version.</summary>
    private void SendRaw(ReadOnlySpan<byte> packet, IPEndPoint target, string who)
    {
        Socket? sock = target.AddressFamily == AddressFamily.InterNetworkV6 ? _sock6 : _sock4;
        if (sock == null) {
            return; // Tests without sockets, or the IP version is switched off.
        }
        try
        {
            sock.SendTo(packet, SocketFlags.None, target);
        }
        catch (SocketException e)
        {
            _log.Syslog(LogLevel.Err, $"[{who}] unable to send: {e.Message}");
        }
    }

    // ------------------------------------------------------------------
    // Telling the partners about our clients
    // ------------------------------------------------------------------

    private void AnnounceRegistered(string node)
    {
        foreach (LinkState link in _links.Values)
        {
            _federation?.Send(link.PeerId, new SendRegCommand(link.SessionId, node));
        }
    }

    private void AnnounceRemoved(string node)
    {
        foreach (LinkState link in _links.Values)
        {
            _federation?.Send(link.PeerId, new SendUnregCommand(link.SessionId, node));
        }
    }

    private void AnnounceAllRemoved()
    {
        foreach (LinkState link in _links.Values)
        {
            _federation?.Send(link.PeerId, new SendFullSyncCommand(link.SessionId, []));
        }
    }
}
