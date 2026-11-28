// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace IpxServer;

/// <summary>
/// The node prefix: the first 4 bytes of every IPX node address a server
/// assigns (the last 2 bytes count the clients, see Server.AssignNode).
///
/// Rules for a prefix:
///   * The first byte is even (group bit 0), so that no client node looks
///     like a multicast address.
///   * The first byte is not 0x00: there are the registration node
///     000000000000 and the server's own node (e.g. 0000000000d5).
///   * The broadcast ffffffffffff cannot arise, as its first byte is odd.
///
/// Where it comes from:
///   * --node-prefix, if given.
///   * Otherwise derived from --server-id (FNV-1a, see Server.Fnv1a64). With
///     about 2.1 billion possible values a collision is practically ruled
///     out (about 0.0002 % for 100 servers). Should it happen anyway, the
///     handshake refuses the link, and one of the two operators sets
///     --node-prefix. (The same server ID always gives the same prefix.)
///   * Without a server ID (no federation) the fixed default 02000000: a
///     single server needs no unique prefix. A fixed value reveals nothing
///     about the machine, unlike e.g. a prefix derived from its host name.
/// </summary>
internal static class NodePrefix
{
    /// <summary>The prefix of a server without --server-id and --node-prefix.</summary>
    public const string Default = "02000000";

    /// <summary>The prefix to use with the given options.</summary>
    public static byte[] Effective(Options opts)
    {
        if (opts.NodePrefix != null) {
            return Convert.FromHexString(opts.NodePrefix);
        }
        if (opts.ServerId != null) {
            return Derive(opts.ServerId);
        }
        return Convert.FromHexString(Default);
    }

    /// <summary>Derives the prefix from a server ID.</summary>
    public static byte[] Derive(string serverId)
    {
        byte[] prefix = new byte[4];
        ulong hash = Server.Fnv1a64(Encoding.ASCII.GetBytes(serverId));
        BinaryPrimitives.WriteUInt32BigEndian(prefix, (uint)(hash >> 32));
        prefix[0] &= 0xfe;
        if (prefix[0] == 0) {
            prefix[0] = 0x02;
        }
        return prefix;
    }

    /// <summary>Checks a prefix given on the command line (8 hex digits).</summary>
    public static bool IsValid(string text)
    {
        if (text.Length != 8 || !uint.TryParse(text, NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out _)) {
            return false;
        }
        byte first = Convert.FromHexString(text)[0];
        return first != 0 && (first & 1) == 0;
    }
}
