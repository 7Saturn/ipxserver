// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace IpxServer.Federation;

/// <summary>Message types of the TCP control connection between two partners.</summary>
internal enum MessageType : byte
{
    // Handshake
    Hello = 0x01,
    Challenge = 0x02,
    Proof = 0x03,
    // After the handshake
    LinkParams = 0x10,
    UdpLearned = 0x11,
    UdpLost = 0x12,
    FullSync = 0x20,
    Reg = 0x21,
    Unreg = 0x22,
    Heartbeat = 0x30,
    Bye = 0x31,
    Error = 0x3f,
}

/// <summary>Reasons sent with BYE.</summary>
internal enum ByeReason : byte
{
    /// <summary>The server shuts down (and will connect again when back).</summary>
    Shutdown = 1,
    /// <summary>The server leaves the federation.</summary>
    Leave = 2,
}

/// <summary>Codes sent with ERROR.</summary>
internal enum ErrorCode : byte
{
    UnsupportedVersion = 1,
    PrefixConflict = 2,
    ProtocolViolation = 3,
}

/// <summary>One message of the control connection.</summary>
internal readonly record struct Frame(MessageType Type, byte[] Payload);

/// <summary>A broken control connection (closed, malformed, timed out).</summary>
internal sealed class LinkException(string message) : Exception(message);

/// <summary>
/// Sends and receives framed messages over the TCP control connection.
///
/// Frame: length (2 bytes, big endian, counts type + payload), type (1 byte),
/// payload. At most 65535 bytes; anything longer ends the connection.
///
/// Receiving never blocks for longer than asked: the socket is polled, so the
/// calling thread can do other things (heartbeats, its queue) in between.
/// Sending blocks for at most the socket's send timeout (10 s).
/// </summary>
internal sealed class FrameChannel : IDisposable
{
    public const int MaxFrameLength = 65535;
    public const int SendTimeoutMs = 10_000;

    private readonly byte[] _buffer = new byte[2 + MaxFrameLength + 4096];
    private int _filled;

    public Socket Socket { get; }

    /// <summary>The partner's address and port as seen on this connection.</summary>
    public IPEndPoint RemoteEndPoint { get; }

    /// <summary>Monotonic time (ms) when the last frame was sent.</summary>
    public long LastSentTicks { get; private set; } = Environment.TickCount64;

    /// <summary>Monotonic time (ms) when the last frame was received.</summary>
    public long LastReceivedTicks { get; private set; } = Environment.TickCount64;

    public FrameChannel(Socket socket)
    {
        Socket = socket;
        Socket.Blocking = true;
        Socket.NoDelay = true;
        Socket.SendTimeout = SendTimeoutMs;
        RemoteEndPoint = Normalize((IPEndPoint)socket.RemoteEndPoint!);
    }

    /// <summary>Turns an IPv4-mapped IPv6 address back into IPv4.</summary>
    public static IPEndPoint Normalize(IPEndPoint endPoint) =>
        endPoint.Address.IsIPv4MappedToIPv6
            ? new IPEndPoint(endPoint.Address.MapToIPv4(), endPoint.Port)
            : endPoint;

    /// <summary>Sends one message.</summary>
    /// <exception cref="LinkException">If the connection is broken or the send times out.</exception>
    public void Send(MessageType type, ReadOnlySpan<byte> payload)
    {
        if (1 + payload.Length > MaxFrameLength) {
            throw new LinkException($"message {type} too long ({payload.Length} bytes)");
        }
        byte[] frame = new byte[3 + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(frame, (ushort)(1 + payload.Length));
        frame[2] = (byte)type;
        payload.CopyTo(frame.AsSpan(3));
        try
        {
            int sent = 0;
            while (sent < frame.Length)
            {
                sent += Socket.Send(frame, sent, frame.Length - sent, SocketFlags.None);
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            throw new LinkException($"send failed: {e.Message}");
        }
        LastSentTicks = Environment.TickCount64;
    }

    /// <summary>
    /// Waits up to <paramref name="timeoutMs"/> for the next message.
    /// Returns false if none arrived in time.
    /// </summary>
    /// <exception cref="LinkException">If the connection was closed or is broken.</exception>
    public bool TryReceive(int timeoutMs, out Frame frame)
    {
        if (TryTakeFrame(out frame)) {
            return true;
        }
        long deadline = Environment.TickCount64 + Math.Max(0, timeoutMs);
        while (true)
        {
            int wait = (int)Math.Max(0, deadline - Environment.TickCount64);
            bool readable;
            try
            {
                readable = Socket.Poll(wait * 1000, SelectMode.SelectRead);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                throw new LinkException($"receive failed: {e.Message}");
            }
            if (!readable) {
                return false;
            }
            int received;
            try
            {
                received = Socket.Receive(_buffer, _filled, _buffer.Length - _filled, SocketFlags.None);
            }
            catch (Exception e) when (e is SocketException or ObjectDisposedException)
            {
                throw new LinkException($"receive failed: {e.Message}");
            }
            if (received == 0) {
                throw new LinkException("connection closed by the partner");
            }
            _filled += received;
            if (TryTakeFrame(out frame)) {
                return true;
            }
            if (Environment.TickCount64 >= deadline) {
                return false;
            }
        }
    }

    /// <summary>Like TryReceive, but a timeout is an error.</summary>
    public Frame Receive(int timeoutMs, string waitingFor)
    {
        if (!TryReceive(timeoutMs, out Frame frame)) {
            throw new LinkException($"timeout waiting for {waitingFor}");
        }
        return frame;
    }

    private bool TryTakeFrame(out Frame frame)
    {
        frame = default;
        if (_filled < 2) {
            return false;
        }
        int length = BinaryPrimitives.ReadUInt16BigEndian(_buffer);
        if (length == 0) {
            throw new LinkException("malformed frame (length 0)");
        }
        if (_filled < 2 + length) {
            return false;
        }
        frame = new Frame((MessageType)_buffer[2], _buffer.AsSpan(3, length - 1).ToArray());
        int consumed = 2 + length;
        Buffer.BlockCopy(_buffer, consumed, _buffer, 0, _filled - consumed);
        _filled -= consumed;
        LastReceivedTicks = Environment.TickCount64;
        return true;
    }

    public void Dispose()
    {
        try
        {
            Socket.Shutdown(SocketShutdown.Both);
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException)
        {
            // Already gone.
        }
        Socket.Dispose();
    }
}

/// <summary>Builds message payloads.</summary>
internal sealed class PayloadWriter
{
    private readonly List<byte> _bytes = new();

    public PayloadWriter Byte(byte value)
    {
        _bytes.Add(value);
        return this;
    }

    public PayloadWriter UInt16(int value)
    {
        _bytes.Add((byte)(value >> 8));
        _bytes.Add((byte)value);
        return this;
    }

    public PayloadWriter Bytes(ReadOnlySpan<byte> value)
    {
        foreach (byte b in value)
        {
            _bytes.Add(b);
        }
        return this;
    }

    /// <summary>A string: 1 byte length, then ASCII.</summary>
    public PayloadWriter String(string value)
    {
        byte[] ascii = Encoding.ASCII.GetBytes(value);
        _bytes.Add(checked((byte)ascii.Length));
        return Bytes(ascii);
    }

    public byte[] ToArray() => _bytes.ToArray();
}

/// <summary>Reads message payloads; every read checks the remaining length.</summary>
internal ref struct PayloadReader(ReadOnlySpan<byte> payload)
{
    private ReadOnlySpan<byte> _rest = payload;

    public readonly bool AtEnd => _rest.IsEmpty;

    public byte Byte()
    {
        Need(1);
        byte value = _rest[0];
        _rest = _rest[1..];
        return value;
    }

    public int UInt16()
    {
        Need(2);
        int value = BinaryPrimitives.ReadUInt16BigEndian(_rest);
        _rest = _rest[2..];
        return value;
    }

    public byte[] Bytes(int count)
    {
        Need(count);
        byte[] value = _rest[..count].ToArray();
        _rest = _rest[count..];
        return value;
    }

    public string String()
    {
        int length = Byte();
        return Encoding.ASCII.GetString(Bytes(length));
    }

    public readonly void End()
    {
        if (!_rest.IsEmpty) {
            throw new LinkException("malformed message (trailing bytes)");
        }
    }

    private readonly void Need(int count)
    {
        if (_rest.Length < count) {
            throw new LinkException("malformed message (too short)");
        }
    }
}

/// <summary>What both partners know after a successful handshake.</summary>
/// <param name="Peer">The partner (from the partner file).</param>
/// <param name="SessionKey">S = HMAC(K, "S" || N_I || N_R), fresh for every session.</param>
/// <param name="WeInitiated">True if this server opened the connection.</param>
internal sealed record Session(PeerEntry Peer, byte[] SessionKey, bool WeInitiated);

/// <summary>
/// The handshake. I is the initiator, R the server contacted, K the pair
/// secret. Both prove that they know K without ever sending it, by means of a
/// random number of the other side:
/// <code>
///   I -> R  HELLO      magic "IPXR", version, ID_I, N_I (16 bytes)
///   R       checks ID_I and the sender's address (without answering);
///           on failure it closes the connection without a word
///   R -> I  CHALLENGE  version, ID_R, N_R, M_R = HMAC(K, "R", ID_I, ID_R, N_I, N_R)
///   I       checks ID_R (the partner it dialled) and M_R
///   I -> R  PROOF      M_I = HMAC(K, "I", ID_I, ID_R, N_I, N_R)
///   R       checks M_I
/// </code>
/// The role marks "R"/"I" stop an attacker from letting R answer its own
/// challenge over a second connection (reflection). Both IDs bind the proof
/// to exactly this pair. See Crypto.HmacParts for how the parts are joined.
/// </summary>
internal static class Handshake
{
    public const byte ProtocolVersion = 1;
    public const int NonceLength = 16;
    public const int TimeoutMs = 10_000;

    private static ReadOnlySpan<byte> Magic => "IPXR"u8;

    /// <summary>Runs the handshake as initiator. Throws LinkException on failure.</summary>
    public static Session RunInitiator(FrameChannel channel, string ownId, PeerEntry peer)
    {
        long deadline = Environment.TickCount64 + TimeoutMs;
        byte[] nonceI = Crypto.RandomBytes(NonceLength);
        channel.Send(MessageType.Hello,
                     new PayloadWriter().Bytes(Magic).Byte(ProtocolVersion).String(ownId).Bytes(nonceI).ToArray());

        Frame challenge = channel.Receive(Remaining(deadline), "CHALLENGE");
        if (challenge.Type == MessageType.Error) {
            throw new LinkException($"partner refused: {DescribeError(challenge.Payload)}");
        }
        if (challenge.Type != MessageType.Challenge) {
            throw new LinkException($"expected CHALLENGE, got {challenge.Type}");
        }
        var reader = new PayloadReader(challenge.Payload);
        byte version = reader.Byte();
        string idR = reader.String();
        byte[] nonceR = reader.Bytes(NonceLength);
        byte[] macR = reader.Bytes(Crypto.HashLength);
        reader.End();
        if (version != ProtocolVersion) {
            throw new LinkException($"partner speaks protocol version {version}, we speak {ProtocolVersion}");
        }
        if (idR != peer.ServerId) {
            throw new LinkException($"partner calls itself \"{idR}\", expected \"{peer.ServerId}\"");
        }
        byte[] expected = Mac(peer.Secret, "R", ownId, idR, nonceI, nonceR);
        if (!Crypto.FixedTimeEquals(expected, macR)) {
            throw new LinkException("partner does not know the pair secret");
        }

        channel.Send(MessageType.Proof, Mac(peer.Secret, "I", ownId, idR, nonceI, nonceR));
        return new Session(peer, SessionKey(peer.Secret, nonceI, nonceR), WeInitiated: true);
    }

    /// <summary>
    /// Runs the handshake as the server contacted. <paramref name="lookup"/>
    /// gets the claimed ID and the sender's address and returns the partner,
    /// or null if the claim is not acceptable (unknown ID, wrong address).
    /// Returns null if the connection was refused silently; throws
    /// LinkException on other failures.
    /// </summary>
    public static Session? RunResponder(FrameChannel channel, string ownId,
                                        Func<string, IPAddress, PeerEntry?> lookup)
    {
        long deadline = Environment.TickCount64 + TimeoutMs;
        Frame hello = channel.Receive(Remaining(deadline), "HELLO");
        if (hello.Type != MessageType.Hello) {
            throw new LinkException($"expected HELLO, got {hello.Type}");
        }
        var reader = new PayloadReader(hello.Payload);
        byte[] magic = reader.Bytes(Magic.Length);
        byte version = reader.Byte();
        string idI = reader.String();
        byte[] nonceI = reader.Bytes(NonceLength);
        reader.End();
        if (!magic.AsSpan().SequenceEqual(Magic)) {
            throw new LinkException("not an IPXR connection");
        }

        PeerEntry? peer = lookup(idI, channel.RemoteEndPoint.Address);
        if (peer == null) {
            // Not a word to strangers: they shall not learn which IDs exist.
            return null;
        }
        if (version != ProtocolVersion) {
            channel.Send(MessageType.Error, ErrorPayload(ErrorCode.UnsupportedVersion,
                                                         $"protocol version {ProtocolVersion} required"));
            throw new LinkException($"partner speaks protocol version {version}, we speak {ProtocolVersion}");
        }

        byte[] nonceR = Crypto.RandomBytes(NonceLength);
        channel.Send(MessageType.Challenge,
                     new PayloadWriter().Byte(ProtocolVersion).String(ownId).Bytes(nonceR)
                                        .Bytes(Mac(peer.Secret, "R", idI, ownId, nonceI, nonceR)).ToArray());

        Frame proof = channel.Receive(Remaining(deadline), "PROOF");
        if (proof.Type != MessageType.Proof) {
            throw new LinkException($"expected PROOF, got {proof.Type}");
        }
        byte[] expected = Mac(peer.Secret, "I", idI, ownId, nonceI, nonceR);
        if (!Crypto.FixedTimeEquals(expected, proof.Payload)) {
            throw new LinkException($"\"{idI}\" does not know the pair secret");
        }
        return new Session(peer, SessionKey(peer.Secret, nonceI, nonceR), WeInitiated: false);
    }

    private static byte[] Mac(byte[] secret, string role, string idI, string idR, byte[] nonceI, byte[] nonceR) =>
        Crypto.HmacParts(secret, Crypto.Ascii(role), Crypto.Ascii(idI), Crypto.Ascii(idR), nonceI, nonceR);

    private static byte[] SessionKey(byte[] secret, byte[] nonceI, byte[] nonceR) =>
        Crypto.HmacParts(secret, Crypto.Ascii("S"), nonceI, nonceR);

    /// <summary>The key a server's probes are authenticated with: U = HMAC(S, "U", sender ID).</summary>
    public static byte[] ProbeKey(byte[] sessionKey, string senderId) =>
        Crypto.HmacParts(sessionKey, Crypto.Ascii("U"), Crypto.Ascii(senderId));

    public static byte[] ErrorPayload(ErrorCode code, string text) =>
        new PayloadWriter().Byte((byte)code).String(text).ToArray();

    public static string DescribeError(byte[] payload)
    {
        try
        {
            var reader = new PayloadReader(payload);
            var code = (ErrorCode)reader.Byte();
            return $"{code}: {reader.String()}";
        }
        catch (LinkException)
        {
            return "malformed ERROR";
        }
    }

    private static int Remaining(long deadline) => (int)Math.Max(0, deadline - Environment.TickCount64);
}
