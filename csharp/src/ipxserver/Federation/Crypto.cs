// ipxserver - standalone dosbox IPX server (C# port of perl/ipxserver.pl)
// See the copyright notice in Program.cs.

using System.Buffers.Binary;
using System.Text;

namespace IpxServer.Federation;

/// <summary>
/// The cryptographic building blocks of the federation: SHA-256, HMAC-SHA256
/// and random bytes.
///
/// Why written by hand instead of using System.Security.Cryptography? On
/// Linux, .NET implements HMACSHA256 and also RandomNumberGenerator with
/// OpenSSL (libssl/libcrypto is loaded as soon as they are used). The server
/// avoids that dependency on purpose, see also Server.Fnv1a64. So there is
/// one code path for all platforms, without OpenSSL:
///
///   * SHA-256 and HMAC-SHA256 below, plain C#, checked against the test
///     vectors of FIPS 180-4 and RFC 4231 (see the tests).
///   * Random bytes from Guid.NewGuid(), see <see cref="RandomBytes"/>.
///
/// Everything cryptographic is in this one file, so it can easily be swapped
/// for something else later.
/// </summary>
internal static class Crypto
{
    /// <summary>Length of a SHA-256 hash and of an HMAC-SHA256 in bytes.</summary>
    public const int HashLength = 32;

    private const int BlockLength = 64;

    private static readonly uint[] RoundConstants =
    [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    /// <summary>SHA-256 of the given data (FIPS 180-4).</summary>
    public static byte[] Sha256(ReadOnlySpan<byte> data)
    {
        Span<uint> state =
        [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ];

        int fullBlocks = data.Length / BlockLength;
        for (int i = 0; i < fullBlocks; i++)
        {
            ProcessBlock(state, data.Slice(i * BlockLength, BlockLength));
        }

        // Padding: the rest of the data, a 1 bit, zeros, and the length of
        // the data in bits as a 64 bit number. That makes one or two blocks.
        Span<byte> tail = stackalloc byte[2 * BlockLength];
        tail.Clear();
        ReadOnlySpan<byte> rest = data[(fullBlocks * BlockLength)..];
        rest.CopyTo(tail);
        tail[rest.Length] = 0x80;
        int tailLength = rest.Length + 1 + 8 <= BlockLength ? BlockLength : 2 * BlockLength;
        BinaryPrimitives.WriteUInt64BigEndian(tail[(tailLength - 8)..], (ulong)data.Length * 8);
        for (int offset = 0; offset < tailLength; offset += BlockLength)
        {
            ProcessBlock(state, tail.Slice(offset, BlockLength));
        }

        byte[] hash = new byte[HashLength];
        for (int i = 0; i < 8; i++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(hash.AsSpan(i * 4), state[i]);
        }
        return hash;
    }

    private static void ProcessBlock(Span<uint> state, ReadOnlySpan<byte> block)
    {
        Span<uint> w = stackalloc uint[64];
        for (int t = 0; t < 16; t++)
        {
            w[t] = BinaryPrimitives.ReadUInt32BigEndian(block[(t * 4)..]);
        }
        for (int t = 16; t < 64; t++)
        {
            uint s0 = uint.RotateRight(w[t - 15], 7) ^ uint.RotateRight(w[t - 15], 18) ^ (w[t - 15] >> 3);
            uint s1 = uint.RotateRight(w[t - 2], 17) ^ uint.RotateRight(w[t - 2], 19) ^ (w[t - 2] >> 10);
            w[t] = w[t - 16] + s0 + w[t - 7] + s1;
        }

        uint a = state[0], b = state[1], c = state[2], d = state[3];
        uint e = state[4], f = state[5], g = state[6], h = state[7];
        for (int t = 0; t < 64; t++)
        {
            uint sum1 = uint.RotateRight(e, 6) ^ uint.RotateRight(e, 11) ^ uint.RotateRight(e, 25);
            uint choice = (e & f) ^ (~e & g);
            uint temp1 = h + sum1 + choice + RoundConstants[t] + w[t];
            uint sum0 = uint.RotateRight(a, 2) ^ uint.RotateRight(a, 13) ^ uint.RotateRight(a, 22);
            uint majority = (a & b) ^ (a & c) ^ (b & c);
            uint temp2 = sum0 + majority;
            h = g;
            g = f;
            f = e;
            e = d + temp1;
            d = c;
            c = b;
            b = a;
            a = temp1 + temp2;
        }
        state[0] += a;
        state[1] += b;
        state[2] += c;
        state[3] += d;
        state[4] += e;
        state[5] += f;
        state[6] += g;
        state[7] += h;
    }

    /// <summary>HMAC-SHA256 of the given data with the given key (RFC 2104).</summary>
    public static byte[] HmacSha256(ReadOnlySpan<byte> key, ReadOnlySpan<byte> data)
    {
        Span<byte> blockKey = stackalloc byte[BlockLength];
        blockKey.Clear();
        if (key.Length > BlockLength) {
            Sha256(key).CopyTo(blockKey);
        }
        else {
            key.CopyTo(blockKey);
        }

        byte[] inner = new byte[BlockLength + data.Length];
        for (int i = 0; i < BlockLength; i++)
        {
            inner[i] = (byte)(blockKey[i] ^ 0x36);
        }
        data.CopyTo(inner.AsSpan(BlockLength));
        byte[] innerHash = Sha256(inner);

        byte[] outer = new byte[BlockLength + HashLength];
        for (int i = 0; i < BlockLength; i++)
        {
            outer[i] = (byte)(blockKey[i] ^ 0x5c);
        }
        innerHash.CopyTo(outer.AsSpan(BlockLength));
        return Sha256(outer);
    }

    /// <summary>
    /// HMAC-SHA256 over several parts, each preceded by its length (one
    /// byte), so that no two different sets of parts produce the same input.
    /// Used for all MACs and keys of the federation protocol.
    /// </summary>
    public static byte[] HmacParts(ReadOnlySpan<byte> key, params ReadOnlySpan<byte[]> parts)
    {
        int length = 0;
        foreach (byte[] part in parts)
        {
            length += 1 + part.Length;
        }
        byte[] data = new byte[length];
        int offset = 0;
        foreach (byte[] part in parts)
        {
            data[offset++] = checked((byte)part.Length);
            part.CopyTo(data, offset);
            offset += part.Length;
        }
        return HmacSha256(key, data);
    }

    /// <summary>The ASCII bytes of a string, for use with <see cref="HmacParts"/>.</summary>
    public static byte[] Ascii(string text) => Encoding.ASCII.GetBytes(text);

    /// <summary>
    /// Compares two byte sequences in constant time, so that the time taken
    /// does not tell an attacker how many leading bytes were right.
    /// </summary>
    public static bool FixedTimeEquals(ReadOnlySpan<byte> left, ReadOnlySpan<byte> right)
    {
        if (left.Length != right.Length) {
            return false;
        }
        int difference = 0;
        for (int i = 0; i < left.Length; i++)
        {
            difference |= left[i] ^ right[i];
        }
        return difference == 0;
    }

    /// <summary>
    /// Fills the buffer with random bytes from Guid.NewGuid().
    ///
    /// According to the .NET documentation, Guid.NewGuid() takes 122 bits
    /// from the operating system's cryptographically secure random number
    /// generator on all platforms (Windows: CoCreateGuid, others: since .NET 6
    /// the OS's CSPRNG directly), and it does not load OpenSSL. The same
    /// documentation still advises against NewGuid for cryptography, mainly
    /// because older .NET versions gave no such guarantee. For this server's
    /// threat model that is acceptable; should it ever change, this is the
    /// one place to change. Only the 122 random bits of each Guid are used:
    /// the 6 fixed version and variant bits are skipped.
    /// </summary>
    public static void RandomBytes(Span<byte> buffer)
    {
        int bitsFilled = 0;
        buffer.Clear();
        Span<byte> guidBytes = stackalloc byte[16];
        while (bitsFilled < buffer.Length * 8)
        {
            Guid.NewGuid().TryWriteBytes(guidBytes, bigEndian: true, out _);
            for (int bit = 0; bit < 128 && bitsFilled < buffer.Length * 8; bit++)
            {
                // Version: bits 48..51, variant: bits 64..65 (big endian order).
                if (bit is >= 48 and <= 51 or 64 or 65) {
                    continue;
                }
                int value = (guidBytes[bit / 8] >> (7 - bit % 8)) & 1;
                buffer[bitsFilled / 8] |= (byte)(value << (7 - bitsFilled % 8));
                bitsFilled++;
            }
        }
    }

    /// <summary>
    /// A new pair secret: a random UUID (122 random bits), as printed by
    /// --generate-secret and entered in the partner files of both servers.
    /// </summary>
    public static string NewSecret() => Guid.NewGuid().ToString();

    /// <summary>Returns the given number of random bytes, see <see cref="RandomBytes"/>.</summary>
    public static byte[] RandomBytes(int count)
    {
        byte[] bytes = new byte[count];
        RandomBytes(bytes);
        return bytes;
    }
}
