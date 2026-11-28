// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Globalization;
using System.Net;

namespace IpxServer.Federation;

/// <summary>One partner server from the partner file.</summary>
/// <param name="ServerId">The partner's server ID (its --server-id).</param>
/// <param name="Host">Host name or IP address: target of outgoing connections
/// and the address incoming connections of this partner must come from.</param>
/// <param name="Address">The parsed address if <paramref name="Host"/> is an IP
/// literal, null for host names.</param>
/// <param name="Port">The partner's TCP federation port.</param>
/// <param name="Secret">The pair secret (16 bytes), shared by this pair only.</param>
internal sealed record PeerEntry(string ServerId, string Host, IPAddress? Address, int Port, byte[] Secret);

/// <summary>
/// Reads the partner file (--peers). One line per partner:
/// <code>
///   # comment
///   server-id   host-or-ip   tcp-port   pair-secret
/// </code>
/// The pair secret is a UUID, as printed by --generate-secret. Both servers
/// of a pair enter the same secret for each other.
/// </summary>
internal static class PeerConfig
{
    /// <summary>Longest allowed server ID.</summary>
    public const int MaxServerIdLength = 64;

    /// <summary>
    /// Checks a server ID: 1 to 64 printable ASCII characters without spaces.
    /// </summary>
    public static bool IsValidServerId(string id) =>
        id.Length is > 0 and <= MaxServerIdLength && id.All(c => c is > ' ' and <= '~');

    /// <summary>Reads and checks the partner file.</summary>
    /// <exception cref="ProperExitException">If the file is unreadable or faulty.</exception>
    public static List<PeerEntry> Load(string path, string ownServerId)
    {
        string[] lines;
        try
        {
            lines = File.ReadAllLines(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException
                                      or NotSupportedException or ArgumentException)
        {
            throw Fault($"Could not read partner file {path}: {e.Message}");
        }
        return Parse(lines, ownServerId, path);
    }

    /// <summary>Parses the lines of a partner file (separate for the tests).</summary>
    public static List<PeerEntry> Parse(IEnumerable<string> lines, string ownServerId, string source)
    {
        var peers = new List<PeerEntry>();
        int lineNumber = 0;
        foreach (string rawLine in lines)
        {
            lineNumber++;
            int comment = rawLine.IndexOf('#');
            string line = (comment >= 0 ? rawLine[..comment] : rawLine).Trim();
            if (line.Length == 0) {
                continue;
            }
            string where = $"{source}, line {lineNumber}";
            string[] fields = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length != 4) {
                throw Fault($"{where}: expected 4 fields (server-id host port secret), found {fields.Length}");
            }

            string serverId = fields[0];
            if (!IsValidServerId(serverId)) {
                throw Fault($"{where}: invalid server ID \"{serverId}\" (1 to {MaxServerIdLength} characters, no spaces)");
            }
            if (serverId == ownServerId) {
                throw Fault($"{where}: \"{serverId}\" is this server's own ID");
            }
            if (peers.Any(peer => peer.ServerId == serverId)) {
                throw Fault($"{where}: server ID \"{serverId}\" is listed twice");
            }

            string host = fields[1];
            string literal = host.StartsWith('[') && host.EndsWith(']') ? host[1..^1] : host;
            IPAddress? address = IPAddress.TryParse(literal, out IPAddress? parsed) ? parsed : null;
            if (address != null) {
                host = literal;
            }

            if (!int.TryParse(fields[2], NumberStyles.None, CultureInfo.InvariantCulture, out int port)
                || port is <= 0 or >= 65536) {
                throw Fault($"{where}: invalid port \"{fields[2]}\" (0 < n < 65536)");
            }

            if (!Guid.TryParse(fields[3], out Guid secret)) {
                throw Fault($"{where}: invalid pair secret (expected a UUID, see --generate-secret)");
            }

            peers.Add(new PeerEntry(serverId, host, address, port, secret.ToByteArray(bigEndian: true)));
        }
        return peers;
    }

    private static ProperExitException Fault(string message) =>
        new(ExitCode.PeerConfigFault, message);
}
