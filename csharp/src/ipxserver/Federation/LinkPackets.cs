// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Buffers.Binary;

namespace IpxServer.Federation;

/// <summary>
/// The UDP packets partner servers exchange besides the relayed IPX packets
/// themselves: probes (which teach the partner our UDP end point) and
/// fragments (big relay packets split up for IPv6 links).
///
/// Both look like IPX packets: checksum 0xffff, a correct length field, and
/// the network number "IPXR" (49 50 58 52) as destination and source
/// network. DOSBox clients only ever use network 00000000, and the server
/// drops everything else from clients anyway (see Server.IpxDecode). So these
/// packets can never be confused with client traffic, and they are
/// recognised before any client checks happen.
///
/// Layout (after the 30 byte IPX header, whose source node is the sender's
/// node prefix followed by 0000):
/// <code>
///   Probe (64 bytes in total):
///     30  1  version (1)
///     31  1  kind: 1 = probe
///     32  8  link ID, assigned by the receiver in LINK_PARAMS
///     40  8  counter, starting at 1 in every session
///     48 16  MAC = HMAC-SHA256(U, link ID || counter), first 16 bytes
///   Fragment (36 bytes + data):
///     30  1  version (1)
///     31  1  kind: 2 = fragment
///     32  2  fragment ID (same for all parts of one packet)
///     34  1  part number, 0 based
///     35  1  number of parts
///     36  *  data
/// </code>
/// </summary>
internal static class LinkPackets
{
    /// <summary>The network number marking link packets: "IPXR" in ASCII.</summary>
    public static ReadOnlySpan<byte> LinkNetwork => "IPXR"u8;

    public const byte Version = 1;
    public const byte KindProbe = 1;
    public const byte KindFragment = 2;

    public const int ProbeLength = 64;
    public const int ProbeMacLength = 16;
    public const int FragmentHeaderLength = 36;

    /// <summary>Biggest data part of a fragment, so that it fits the IPv6 limit.</summary>
    public const int MaxFragmentData = Ipx.MaxPayloadSizeIpv6 - FragmentHeaderLength;

    /// <summary>Is this UDP payload a link packet (probe or fragment)?</summary>
    public static bool IsLinkPacket(ReadOnlySpan<byte> packet) =>
        packet.Length >= Ipx.HeaderLength + 2
        && packet.Slice(6, 4).SequenceEqual(LinkNetwork);

    /// <summary>The kind byte of a link packet (call <see cref="IsLinkPacket"/> first).</summary>
    public static byte KindOf(ReadOnlySpan<byte> packet) => packet[31];

    /// <summary>Writes the IPX header shared by probes and fragments.</summary>
    private static void WriteHeader(Span<byte> packet, int length, ReadOnlySpan<byte> senderPrefix)
    {
        packet[..Ipx.HeaderLength].Clear();
        BinaryPrimitives.WriteUInt16BigEndian(packet, Ipx.ChecksumConst);
        BinaryPrimitives.WriteUInt16BigEndian(packet[2..], (ushort)length);
        LinkNetwork.CopyTo(packet[6..]);
        LinkNetwork.CopyTo(packet[18..]);
        senderPrefix.CopyTo(packet[22..]);
        packet[30] = Version;
    }

    /// <summary>Checks the IPX header fields of a link packet.</summary>
    private static bool HeaderIsValid(ReadOnlySpan<byte> packet) =>
        BinaryPrimitives.ReadUInt16BigEndian(packet) == Ipx.ChecksumConst
        && BinaryPrimitives.ReadUInt16BigEndian(packet[2..]) == packet.Length
        && packet[30] == Version;

    /// <summary>The MAC of a probe.</summary>
    public static byte[] ProbeMac(ReadOnlySpan<byte> key, ulong linkId, ulong counter)
    {
        Span<byte> data = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(data, linkId);
        BinaryPrimitives.WriteUInt64BigEndian(data[8..], counter);
        return Crypto.HmacSha256(key, data)[..ProbeMacLength];
    }

    /// <summary>Builds a probe.</summary>
    public static byte[] BuildProbe(ReadOnlySpan<byte> senderPrefix, ulong linkId, ulong counter,
                                    ReadOnlySpan<byte> key)
    {
        byte[] packet = new byte[ProbeLength];
        WriteHeader(packet, ProbeLength, senderPrefix);
        packet[31] = KindProbe;
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(32), linkId);
        BinaryPrimitives.WriteUInt64BigEndian(packet.AsSpan(40), counter);
        ProbeMac(key, linkId, counter).CopyTo(packet, 48);
        return packet;
    }

    /// <summary>
    /// Reads link ID and counter of a probe. The MAC is checked by the caller,
    /// who first has to find the key by the link ID.
    /// </summary>
    public static bool TryParseProbe(ReadOnlySpan<byte> packet, out ulong linkId, out ulong counter,
                                     out ReadOnlySpan<byte> mac)
    {
        linkId = 0;
        counter = 0;
        mac = default;
        if (packet.Length != ProbeLength || !HeaderIsValid(packet) || packet[31] != KindProbe) {
            return false;
        }
        linkId = BinaryPrimitives.ReadUInt64BigEndian(packet[32..]);
        counter = BinaryPrimitives.ReadUInt64BigEndian(packet[40..]);
        mac = packet.Slice(48, ProbeMacLength);
        return true;
    }

    /// <summary>
    /// Splits a relay packet into fragments of at most
    /// <see cref="Ipx.MaxPayloadSizeIpv6"/> bytes each.
    /// </summary>
    public static List<byte[]> Split(ReadOnlySpan<byte> packet, ReadOnlySpan<byte> senderPrefix,
                                     ushort fragmentId)
    {
        int parts = (packet.Length + MaxFragmentData - 1) / MaxFragmentData;
        var fragments = new List<byte[]>(parts);
        for (int part = 0; part < parts; part++)
        {
            ReadOnlySpan<byte> data = packet.Slice(part * MaxFragmentData,
                                                   Math.Min(MaxFragmentData, packet.Length - part * MaxFragmentData));
            byte[] fragment = new byte[FragmentHeaderLength + data.Length];
            WriteHeader(fragment, fragment.Length, senderPrefix);
            fragment[31] = KindFragment;
            BinaryPrimitives.WriteUInt16BigEndian(fragment.AsSpan(32), fragmentId);
            fragment[34] = (byte)part;
            fragment[35] = (byte)parts;
            data.CopyTo(fragment.AsSpan(FragmentHeaderLength));
            fragments.Add(fragment);
        }
        return fragments;
    }

    /// <summary>Reads the fields of a fragment.</summary>
    public static bool TryParseFragment(ReadOnlySpan<byte> packet, out ushort fragmentId, out int part,
                                        out int parts, out ReadOnlySpan<byte> data)
    {
        fragmentId = 0;
        part = 0;
        parts = 0;
        data = default;
        if (packet.Length <= FragmentHeaderLength || !HeaderIsValid(packet) || packet[31] != KindFragment) {
            return false;
        }
        fragmentId = BinaryPrimitives.ReadUInt16BigEndian(packet[32..]);
        part = packet[34];
        parts = packet[35];
        data = packet[FragmentHeaderLength..];
        // Relay packets are at most 1452 bytes, which always makes two parts.
        return parts == 2 && part < parts;
    }
}

/// <summary>
/// Puts fragments of one partner back together. At most
/// <see cref="MaxPending"/> incomplete packets are kept; an incomplete packet
/// is dropped after <see cref="Timeout"/>. Main loop only.
/// </summary>
internal sealed class Reassembler
{
    public const int MaxPending = 16;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);

    private sealed class Pending
    {
        public required byte[]?[] Parts { get; init; }
        public long CreatedTicks { get; init; }
    }

    private readonly Dictionary<ushort, Pending> _pending = new();

    /// <summary>
    /// Adds a fragment. Returns the complete packet when the last part has
    /// arrived, null otherwise. <paramref name="nowTicks"/> is a monotonic
    /// time in milliseconds (Environment.TickCount64).
    /// </summary>
    public byte[]? Add(ushort fragmentId, int part, int parts, ReadOnlySpan<byte> data, long nowTicks)
    {
        DropExpired(nowTicks);
        if (!_pending.TryGetValue(fragmentId, out Pending? pending) || pending.Parts.Length != parts) {
            if (_pending.Count >= MaxPending) {
                // Make room by dropping the oldest incomplete packet.
                ushort oldest = _pending.MinBy(entry => entry.Value.CreatedTicks).Key;
                _pending.Remove(oldest);
            }
            pending = new Pending { Parts = new byte[]?[parts], CreatedTicks = nowTicks };
            _pending[fragmentId] = pending;
        }
        pending.Parts[part] = data.ToArray();
        if (pending.Parts.Any(p => p == null)) {
            return null;
        }
        _pending.Remove(fragmentId);
        return pending.Parts.SelectMany(p => p!).ToArray();
    }

    private void DropExpired(long nowTicks)
    {
        long limit = (long)(Timeout.TotalMilliseconds);
        foreach (ushort id in _pending.Where(entry => nowTicks - entry.Value.CreatedTicks > limit)
                                      .Select(entry => entry.Key).ToList())
        {
            _pending.Remove(id);
        }
    }
}
