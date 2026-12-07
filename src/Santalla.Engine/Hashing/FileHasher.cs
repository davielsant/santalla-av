using System.Buffers;
using System.Security.Cryptography;
using Santalla.Core.Models;

namespace Santalla.Engine.Hashing;

/// <summary>Calcula SHA-256, SHA-1 y MD5 en una sola lectura secuencial.</summary>
public static class FileHasher
{
    private const int BufferSize = 1024 * 1024;

    public static FileHashes Compute(string path, CancellationToken ct = default)
    {
        using var fs = OpenShared(path);
        return Compute(fs, ct);
    }

    public static FileHashes Compute(Stream stream, CancellationToken ct = default)
    {
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var sha1 = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
        using var md5 = IncrementalHash.CreateHash(HashAlgorithmName.MD5);
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        long total = 0;
        try
        {
            int read;
            while ((read = stream.Read(buffer, 0, BufferSize)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                var span = buffer.AsSpan(0, read);
                sha256.AppendData(span);
                sha1.AppendData(span);
                md5.AppendData(span);
                total += read;
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
        return new FileHashes(
            Convert.ToHexStringLower(sha256.GetHashAndReset()),
            Convert.ToHexStringLower(sha1.GetHashAndReset()),
            Convert.ToHexStringLower(md5.GetHashAndReset()),
            total);
    }

    /// <summary>Abre en solo lectura permitiendo que otros procesos sigan usando el archivo.</summary>
    public static FileStream OpenShared(string path) =>
        new(path, new FileStreamOptions
        {
            Mode = FileMode.Open,
            Access = FileAccess.Read,
            Share = FileShare.ReadWrite | FileShare.Delete,
            Options = FileOptions.SequentialScan,
            BufferSize = 0,
        });
}
