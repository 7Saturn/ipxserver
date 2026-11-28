// Tests for the federation of ipxserver (see Federation/ and Server.Federation.cs).
//
//  * unit tests: cryptography (with the official test vectors), partner
//    file, link packets, handshake over loopback TCP
//  * main loop tests without threads: link events are fed in directly
//  * integration tests: two complete federated servers on the loopback
//    interface, with dosbox-like clients on both

using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using IpxServer.Federation;

namespace IpxServer.Tests;

internal static partial class Tests
{
    private static void RunFederationTests()
    {
        Run(nameof(Sha256TestVectors), Sha256TestVectors);
        Run(nameof(HmacSha256TestVectors), HmacSha256TestVectors);
        Run(nameof(RandomBytesAndSecrets), RandomBytesAndSecrets);
        Run(nameof(FederationOptions), FederationOptions);
        Run(nameof(PartnerFile), PartnerFile);
        Run(nameof(ProbesAndFragments), ProbesAndFragments);
        Run(nameof(HandshakeOverTcp), HandshakeOverTcp);
        Run(nameof(RelayRulesWithoutThreads), RelayRulesWithoutThreads);
        Run(nameof(TwoFederatedServers), TwoFederatedServers);
        Run(nameof(PrefixConflictRefusesLink), PrefixConflictRefusesLink);
    }

    // ------------------------------------------------------------------
    // Unit tests
    // ------------------------------------------------------------------

    /// <summary>FIPS 180-4 / NIST examples.</summary>
    private static void Sha256TestVectors()
    {
        Equal("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
              Hex(Crypto.Sha256([])), "SHA-256 of nothing");
        Equal("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
              Hex(Crypto.Sha256("abc"u8)), "SHA-256 of abc");
        Equal("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
              Hex(Crypto.Sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"u8)),
              "SHA-256 of 448 bits");
        Equal("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
              Hex(Crypto.Sha256(Encoding.ASCII.GetBytes(new string('a', 1_000_000)))),
              "SHA-256 of a million a");
        // Lengths around the padding boundary (55, 56, 63, 64 bytes) against .NET's own implementation.
        foreach (int length in new[] { 55, 56, 63, 64, 65, 119, 120 })
        {
            byte[] data = Enumerable.Range(0, length).Select(i => (byte)i).ToArray();
            Equal(Hex(System.Security.Cryptography.SHA256.HashData(data)), Hex(Crypto.Sha256(data)),
                  $"SHA-256 of {length} bytes");
        }
    }

    /// <summary>RFC 4231, test cases 1, 2, 3, 4, 6 and 7.</summary>
    private static void HmacSha256TestVectors()
    {
        Equal("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
              Hex(Crypto.HmacSha256(Enumerable.Repeat((byte)0x0b, 20).ToArray(), "Hi There"u8)), "case 1");
        Equal("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
              Hex(Crypto.HmacSha256("Jefe"u8, "what do ya want for nothing?"u8)), "case 2");
        Equal("773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
              Hex(Crypto.HmacSha256(Enumerable.Repeat((byte)0xaa, 20).ToArray(),
                                    Enumerable.Repeat((byte)0xdd, 50).ToArray())), "case 3");
        Equal("82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
              Hex(Crypto.HmacSha256(Convert.FromHexString("0102030405060708090a0b0c0d0e0f10111213141516171819"),
                                    Enumerable.Repeat((byte)0xcd, 50).ToArray())), "case 4");
        byte[] longKey = Enumerable.Repeat((byte)0xaa, 131).ToArray();
        Equal("60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
              Hex(Crypto.HmacSha256(longKey, "Test Using Larger Than Block-Size Key - Hash Key First"u8)),
              "case 6");
        Equal("9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
              Hex(Crypto.HmacSha256(longKey, Encoding.ASCII.GetBytes(
                  "This is a test using a larger than block-size key and a larger than block-size data."
                  + " The key needs to be hashed before being used by the HMAC algorithm."))), "case 7");
        Check(Crypto.FixedTimeEquals([1, 2, 3], [1, 2, 3]), "equal bytes");
        Check(!Crypto.FixedTimeEquals([1, 2, 3], [1, 2, 4]), "different bytes");
        Check(!Crypto.FixedTimeEquals([1, 2, 3], [1, 2]), "different lengths");
    }

    private static void RandomBytesAndSecrets()
    {
        byte[] a = Crypto.RandomBytes(32);
        byte[] b = Crypto.RandomBytes(32);
        Check(!a.SequenceEqual(b), "two random values differ");
        Check(a.Distinct().Count() > 8, "random bytes are not constant");
        Check(Guid.TryParse(Crypto.NewSecret(), out _), "a secret is a UUID");
        Equal(ExitCode.AllOk, ExitCodeOf(() => Options.Parse(["--generate-secret"])), "--generate-secret ends the program");
    }

    private static void FederationOptions()
    {
        Options opts = Options.Parse(["--server-id", "ipx.example.org", "--peers", "peers.conf", "-p", "2130",
                                      "--node-prefix", "4a02c3f1", "--peer-max-nodes", "10",
                                      "--peer-max-rate", "0"]);
        Equal("ipx.example.org", opts.ServerId, "--server-id");
        Equal("peers.conf", opts.PeersFile, "--peers");
        Equal(2130, opts.FedPort, "federation port follows -p");
        Equal("4a02c3f1", opts.NodePrefix, "--node-prefix");
        Equal(10, opts.PeerMaxNodes, "--peer-max-nodes");
        Equal(0, opts.PeerMaxRate, "--peer-max-rate");
        Equal(3000, Options.Parse(["--fed-port", "3000"]).FedPort, "--fed-port");
        Equal(Options.DefaultPeerMaxNodes, Options.Parse([]).PeerMaxNodes, "default node limit");
        Equal(Options.DefaultPeerMaxRate, Options.Parse([]).PeerMaxRate, "default rate limit");

        Equal(ExitCode.CliParameterFault, ExitCodeOf(() => Options.Parse(["--peers", "x"])), "--peers needs --server-id");
        Equal(ExitCode.CliParameterFault, ExitCodeOf(() => Options.Parse(["--server-id", "a b"])), "space in server ID");
        Equal(ExitCode.CliParameterFault, ExitCodeOf(() => Options.Parse(["--node-prefix", "01020304"])), "odd prefix");
        Equal(ExitCode.CliParameterFault, ExitCodeOf(() => Options.Parse(["--peer-max-rate", "-1"])), "negative limit");
    }

    private static void PartnerFile()
    {
        string secret = Crypto.NewSecret();
        List<PeerEntry> peers = PeerConfig.Parse(
        [
            "# partner servers",
            $"beta    192.0.2.7         2130  {secret}   # with comment",
            "",
            $"gamma   [2001:db8::5]     213   {secret}",
            $"delta   ipx.example.net   213   {secret}",
        ], "alpha", "test");
        Equal(3, peers.Count, "three partners");
        Equal("192.0.2.7", peers[0].Address?.ToString(), "IPv4 literal");
        Equal("2001:db8::5", peers[1].Address?.ToString(), "IPv6 literal in brackets");
        Check(peers[2].Address == null && peers[2].Host == "ipx.example.net", "host name");
        Equal(16, peers[0].Secret.Length, "secret has 16 bytes");

        ExitCode Fault(string line) => ExitCodeOf(() => PeerConfig.Parse([line], "alpha", "test"));
        Equal(ExitCode.PeerConfigFault, Fault($"beta 192.0.2.7 2130"), "missing field");
        Equal(ExitCode.PeerConfigFault, Fault($"beta 192.0.2.7 70000 {secret}"), "bad port");
        Equal(ExitCode.PeerConfigFault, Fault($"beta 192.0.2.7 2130 not-a-uuid"), "bad secret");
        Equal(ExitCode.PeerConfigFault, Fault($"alpha 192.0.2.7 2130 {secret}"), "own ID");
        Equal(ExitCode.PeerConfigFault,
              ExitCodeOf(() => PeerConfig.Parse([$"beta h 1 {secret}", $"beta h 2 {secret}"], "alpha", "test")),
              "duplicate ID");
    }

    private static void ProbesAndFragments()
    {
        byte[] key = Crypto.RandomBytes(32);
        byte[] prefix = Convert.FromHexString("4a02c3f1");
        byte[] probe = LinkPackets.BuildProbe(prefix, 0x1122334455667788, 7, key);
        Equal(LinkPackets.ProbeLength, probe.Length, "probe length");
        Check(LinkPackets.IsLinkPacket(probe), "probe is a link packet");
        Check(LinkPackets.TryParseProbe(probe, out ulong id, out ulong counter, out ReadOnlySpan<byte> mac),
              "probe parses");
        Equal(0x1122334455667788UL, id, "probe ID");
        Equal(7UL, counter, "probe counter");
        Check(Crypto.FixedTimeEquals(LinkPackets.ProbeMac(key, id, counter), mac), "probe MAC");
        Check(!LinkPackets.IsLinkPacket(RegistrationPacket()), "client packets are no link packets");

        byte[] big = Enumerable.Range(0, Ipx.MaxPayloadSize).Select(i => (byte)i).ToArray();
        List<byte[]> fragments = LinkPackets.Split(big, prefix, 42);
        Equal(2, fragments.Count, "1452 bytes make two fragments");
        Check(fragments.All(f => f.Length <= Ipx.MaxPayloadSizeIpv6), "every fragment fits the IPv6 limit");
        var reassembler = new Reassembler();
        byte[]? whole = null;
        // Reverse order on purpose.
        foreach (byte[] fragment in Enumerable.Reverse(fragments))
        {
            Check(LinkPackets.TryParseFragment(fragment, out ushort fid, out int part, out int parts,
                                               out ReadOnlySpan<byte> data), "fragment parses");
            whole = reassembler.Add(fid, part, parts, data, 1000);
        }
        Check(whole != null && whole.SequenceEqual(big), "fragments are put together again");

        // An incomplete packet expires.
        LinkPackets.TryParseFragment(fragments[0], out ushort f2, out int p2, out int n2, out ReadOnlySpan<byte> d2);
        Check(reassembler.Add(f2, p2, n2, d2, 1000) == null, "first part alone is incomplete");
        LinkPackets.TryParseFragment(fragments[1], out f2, out p2, out n2, out d2);
        Check(reassembler.Add(f2, p2, n2, d2, 5000) == null, "second part after the timeout does not complete it");
    }

    /// <summary>The handshake between two ends of a real TCP connection.</summary>
    private static void HandshakeOverTcp()
    {
        byte[] secret = Crypto.RandomBytes(16);
        var betaAsSeenByAlpha = new PeerEntry("beta", "127.0.0.1", IPAddress.Loopback, 1, secret);
        var alphaAsSeenByBeta = new PeerEntry("alpha", "127.0.0.1", IPAddress.Loopback, 1, secret);

        (Session? initiator, Session? responder, string? initiatorError) Run(
            PeerEntry expectedByInitiator, Func<string, IPAddress, PeerEntry?> lookup)
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            Session? responderSession = null;
            var responderThread = new Thread(() =>
            {
                using var channel = new FrameChannel(listener.AcceptSocket());
                try
                {
                    responderSession = Handshake.RunResponder(channel, "beta", lookup);
                }
                catch (LinkException)
                {
                    // Checked via the initiator's result.
                }
            });
            responderThread.Start();
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Connect((IPEndPoint)listener.LocalEndpoint);
            Session? initiatorSession = null;
            string? error = null;
            using (var channel = new FrameChannel(socket))
            {
                try
                {
                    initiatorSession = Handshake.RunInitiator(channel, "alpha", expectedByInitiator);
                }
                catch (LinkException e)
                {
                    error = e.Message;
                }
            }
            // Closing our end lets a responder still waiting for PROOF give up at once.
            responderThread.Join(15_000);
            return (initiatorSession, responderSession, error);
        }

        var good = Run(betaAsSeenByAlpha, (id, _) => id == "alpha" ? alphaAsSeenByBeta : null);
        Check(good.initiator != null && good.responder != null, $"handshake succeeds ({good.initiatorError})");
        Check(good.initiator!.SessionKey.SequenceEqual(good.responder!.SessionKey), "both derive the same session key");

        var again = Run(betaAsSeenByAlpha, (id, _) => id == "alpha" ? alphaAsSeenByBeta : null);
        Check(!again.initiator!.SessionKey.SequenceEqual(good.initiator.SessionKey), "every session gets a new key");

        var wrongSecret = Run(betaAsSeenByAlpha with { Secret = Crypto.RandomBytes(16) },
                              (id, _) => id == "alpha" ? alphaAsSeenByBeta : null);
        Check(wrongSecret.initiator == null && wrongSecret.responder == null, "a wrong secret fails on both sides");
        Check(wrongSecret.initiatorError?.Contains("does not know the pair secret") == true,
              $"initiator notices the wrong secret ({wrongSecret.initiatorError})");

        var stranger = Run(betaAsSeenByAlpha, (_, _) => null);
        Check(stranger.initiator == null && stranger.responder == null, "an unknown partner is refused");
        Check(stranger.initiatorError?.Contains("closed") == true,
              $"... without a word ({stranger.initiatorError})");

        var wrongId = Run(betaAsSeenByAlpha with { ServerId = "gamma" },
                          (id, _) => id == "alpha" ? alphaAsSeenByBeta : null);
        Check(wrongId.initiator == null, "the contacted server must be the expected one");
    }

    // ------------------------------------------------------------------
    // Main loop without threads
    // ------------------------------------------------------------------

    /// <summary>
    /// Feeds link events into a server directly and checks the rules for
    /// probes and relayed packets.
    /// </summary>
    private static void RelayRulesWithoutThreads()
    {
        using var env = new TestServer(openSockets: false, configure: opts =>
        {
            opts.ServerId = "alpha";
            opts.PeerMaxRate = 5;
        });
        Server server = env.Server;
        long now = 1_000_000;
        server.MonotonicMs = () => now;

        byte[] sessionKey = Crypto.RandomBytes(32);
        byte[] betaPrefix = Convert.FromHexString("4a02c3f1");
        const ulong probeIdBetaUses = 0x0102030405060708;
        server.ProcessLinkEvent(new LinkUpEvent("beta", 1, betaPrefix, probeIdBetaUses, 99, sessionKey,
                                                IPAddress.Parse("192.0.2.7"), 2130, 0));
        Equal(1, server.LinkCount, "link is up");
        Check(!server.IsLinkActive("beta"), "no game traffic before the end points are known");

        // Probe from beta: teaches alpha beta's (NATed) end point.
        byte[] betaKey = Handshake.ProbeKey(sessionKey, "beta");
        var betaEndPoint = new IPEndPoint(IPAddress.Parse("192.0.2.7"), 40123);
        server.HandlePacket(betaEndPoint, LinkPackets.BuildProbe(betaPrefix, probeIdBetaUses, 1, betaKey), 1000);
        Check(env.Logged("[peer beta] UDP end point of the partner: 192.0.2.7:40123"), "end point learned");

        // A replayed probe from somewhere else must not move the end point.
        var attacker = new IPEndPoint(IPAddress.Parse("198.51.100.1"), 5555);
        server.HandlePacket(attacker, LinkPackets.BuildProbe(betaPrefix, probeIdBetaUses, 1, betaKey), 1001);
        Check(!env.Logged("UDP end point of the partner: 198.51.100.1"), "replayed probe is ignored");
        // A forged probe (wrong key) neither.
        server.HandlePacket(attacker, LinkPackets.BuildProbe(betaPrefix, probeIdBetaUses, 2, Crypto.RandomBytes(32)), 1002);
        Check(!env.Logged("UDP end point of the partner: 198.51.100.1"), "forged probe is ignored");

        server.ProcessLinkEvent(new PeerUdpStateEvent("beta", 1, Learned: true));
        Check(server.IsLinkActive("beta"), "active once both sides know each other");

        // Beta's clients: only nodes with beta's prefix are taken.
        string betaNode = "4a02c3f10001";
        server.ProcessLinkEvent(new RemoteSyncEvent("beta", 1, Replace: true, [betaNode, "0e0e0e0e0001"]));
        Check(server.RemoteNodesOf("beta").SequenceEqual([betaNode]), "foreign prefix is refused");
        Check(env.Logged("with a foreign prefix, ignored"), "foreign prefix is logged");

        // A local client.
        var local = new IPEndPoint(IPAddress.Parse("10.0.0.5"), 50000);
        server.HandlePacket(local, RegistrationPacket(), 1003);
        string localNode = NodeFromLog(env, "[10.0.0.5] registered client ");
        Check(localNode.StartsWith(server.NodePrefixHex), "local node carries alpha's prefix");

        // Relay from beta to the local client.
        server.HandlePacket(betaEndPoint, MakePacket(localNode, 0x4000, betaNode, 0x4000, [1]), 1004);
        Check(env.Logged($"[peer beta] relay {Server.FormatNode(betaNode)} > {Server.FormatNode(localNode)}"),
              "relay packet is delivered");
        // From a node beta never announced: dropped.
        server.HandlePacket(betaEndPoint, MakePacket(localNode, 0x4000, "4a02c3f10099", 0x4000, [1]), 1005);
        Check(env.Logged("[peer beta] packet from unknown node 4a02c3f1:0099 dropped"), "unknown sender is dropped");
        // The same packet from another address is a client packet from an unregistered source.
        server.HandlePacket(attacker, MakePacket(localNode, 0x4000, betaNode, 0x4000, [1]), 1006);
        Check(env.Logged("[198.51.100.1:5555] packet(s) from unregistered source"),
              "relay packets count only from the learned end point");

        // Rate limit: 5 packets per second.
        for (int i = 0; i < 10; i++)
        {
            server.HandlePacket(betaEndPoint, MakePacket(localNode, 0x4000, betaNode, 0x4000, [1]), 1007);
        }
        Check(env.Logged("[peer beta] more than 5 packets/s (--peer-max-rate)"), "rate limit applies");

        // UNREG and link down.
        server.ProcessLinkEvent(new RemoteUnregEvent("beta", 1, betaNode));
        Check(server.RemoteNodesOf("beta").Count == 0, "UNREG removes the node");
        server.ProcessLinkEvent(new LinkDownEvent("beta", 2, "event of another session"));
        Equal(1, server.LinkCount, "events of other sessions are ignored");
        server.ProcessLinkEvent(new LinkDownEvent("beta", 1, "test"));
        Equal(0, server.LinkCount, "link is gone");

        // No valid probe for 90 s: UDP_LOST is reported (logged here, as there is no hub).
        server.ProcessLinkEvent(new LinkUpEvent("beta", 3, betaPrefix, probeIdBetaUses, 99, sessionKey,
                                                IPAddress.Parse("192.0.2.7"), 2130, 0));
        server.HandlePacket(betaEndPoint, LinkPackets.BuildProbe(betaPrefix, probeIdBetaUses, 1, betaKey), 1008);
        now += Server.ProbeLostAfterMs + 1000;
        server.ProcessFederation();
        Check(env.Logged("[peer beta] no valid probe for 90 s"), "a broken UDP path is noticed");
    }

    // ------------------------------------------------------------------
    // Integration tests
    // ------------------------------------------------------------------

    private static int FreeTcpPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    /// <summary>Two servers which list each other as partners.</summary>
    private static (TestServer alpha, TestServer beta) StartPair(string? sharedPrefix = null)
    {
        byte[] secret = Crypto.RandomBytes(16);
        int alphaPort = FreeTcpPort();
        int betaPort = FreeTcpPort();
        var alpha = new TestServer(ipv4Only: true, configure: opts =>
        {
            opts.ServerId = "alpha";
            opts.FedPortOption = alphaPort;
            opts.NodePrefix = sharedPrefix;
        }, peers: [new PeerEntry("beta", "127.0.0.1", IPAddress.Loopback, betaPort, secret)]);
        var beta = new TestServer(ipv4Only: true, configure: opts =>
        {
            opts.ServerId = "beta";
            opts.FedPortOption = betaPort;
            opts.NodePrefix = sharedPrefix;
        }, peers: [new PeerEntry("alpha", "localhost", null, alphaPort, secret)]);
        return (alpha, beta);
    }

    private static bool WaitFor(Func<bool> condition, int milliseconds = 10_000)
    {
        var watch = Stopwatch.StartNew();
        while (!condition())
        {
            if (watch.ElapsedMilliseconds > milliseconds) {
                return false;
            }
            Thread.Sleep(50);
        }
        return true;
    }

    /// <summary>
    /// The whole thing: two servers find each other (both dial at the same
    /// time on start), clients on both sides see each other, a client's idle
    /// timeout and a server's shutdown reach the partner.
    /// </summary>
    private static void TwoFederatedServers()
    {
        var (alpha, beta) = StartPair();
        using (alpha)
        using (beta)
        {
            Check(WaitFor(() => alpha.Server.IsLinkActive("beta") && beta.Server.IsLinkActive("alpha")),
                  "both links become active");
            Check(!alpha.Server.NodePrefixHex.Equals(beta.Server.NodePrefixHex), "prefixes derived from the IDs differ");

            using var a1 = new TestClient(alpha, AddressFamily.InterNetwork);
            using var a2 = new TestClient(alpha, AddressFamily.InterNetwork);
            using var b1 = new TestClient(beta, AddressFamily.InterNetwork);
            a1.Register();
            a2.Register();
            b1.Register();
            Check(WaitFor(() => alpha.Server.RemoteNodesOf("beta").Contains(b1.Node)
                                && beta.Server.RemoteNodesOf("alpha").Contains(a1.Node)
                                && beta.Server.RemoteNodesOf("alpha").Contains(a2.Node)),
                  "registrations reach the partner");

            // Directed packet across the federation, unchanged.
            byte[] directed = MakePacket(b1.Node, 0x4000, a1.Node, 0x4000, [0xca, 0xfe]);
            a1.Send(directed);
            Check(directed.AsSpan().SequenceEqual(b1.Receive()), "b1 receives a1's packet unchanged");
            Check(a2.ReceiveNothing(), "a2 does not");

            // And back.
            byte[] answer = MakePacket(a1.Node, 0x4000, b1.Node, 0x4000, [0xbe, 0xef]);
            b1.Send(answer);
            Check(answer.AsSpan().SequenceEqual(a1.Receive()), "a1 receives b1's answer");

            // Broadcast: local clients and the partner's clients, once each.
            byte[] broadcast = MakePacket(Ipx.BroadcastNode, 0x4000, a1.Node, 0x4000, [7, 7]);
            a1.Send(broadcast);
            Check(broadcast.AsSpan().SequenceEqual(a2.Receive()), "a2 receives the broadcast");
            Check(broadcast.AsSpan().SequenceEqual(b1.Receive()), "b1 receives the broadcast");
            Check(a1.ReceiveNothing() && b1.ReceiveNothing() && a2.ReceiveNothing(),
                  "nobody receives it twice, no loops");

            // A ping of b1 to the broadcast is answered by beta only, not by alpha.
            b1.Send(MakePacket(Ipx.BroadcastNode, 2, b1.Node, 2, []));
            IpxDatagram echo = IpxDatagram.Unpack(b1.Receive());
            Equal(beta.Server.IpxSrvNode, echo.Src.Node, "the own server answers the ping");
            a1.Receive(); // the broadcast ping itself
            a2.Receive();
            Check(b1.ReceiveNothing(), "the partner server does not answer foreign pings");

            // a1 goes idle on alpha: beta learns about it (UNREG).
            alpha.TimeOffset = 4000;
            Check(WaitFor(() => !beta.Server.RemoteNodesOf("alpha").Contains(a1.Node)),
                  "an idle timeout reaches the partner");

            // alpha shuts down: BYE.
            alpha.Stop();
            Check(WaitFor(() => beta.Server.LinkCount == 0, 5000), "beta drops the link at once");
            Check(beta.Logged("[peer alpha] partner said goodbye (Shutdown)"), "BYE is logged");
            Check(beta.Server.RemoteNodesOf("alpha").Count == 0, "alpha's clients are gone on beta");
        }
    }

    private static void PrefixConflictRefusesLink()
    {
        var (alpha, beta) = StartPair(sharedPrefix: "4a02c3f1");
        using (alpha)
        using (beta)
        {
            Check(WaitFor(() => alpha.Logged("is used by both servers") || beta.Logged("is used by both servers")),
                  "the prefix conflict is detected and logged");
            Thread.Sleep(500);
            Equal(0, alpha.Server.LinkCount, "no link on alpha");
            Equal(0, beta.Server.LinkCount, "no link on beta");
        }
    }

    private static string Hex(byte[] bytes) => Convert.ToHexStringLower(bytes);
}
