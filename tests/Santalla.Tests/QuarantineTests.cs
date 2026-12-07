using System.Security.Cryptography;
using Santalla.Engine.Hashing;

namespace Santalla.Tests;

public class QuarantineTests : IDisposable
{
    private readonly TestEnv _env = new();

    [Fact]
    public void Roundtrip_multichunk_file_preserves_content_and_hash()
    {
        var data = RandomNumberGenerator.GetBytes(3 * 1024 * 1024 + 123);
        var f = _env.File("big.bin", data);
        var sha = FileHasher.Compute(f).Sha256;
        using var rt = _env.Runtime();

        var e = rt.Quarantine.Isolate(f, sha, "prueba", "Test.Threat");
        Assert.False(File.Exists(f));
        var blob = Path.Combine(rt.Paths.Quarantine, e.BlobName);
        Assert.True(File.Exists(blob));
        // El contenido no aparece en claro dentro del blob.
        Assert.False(File.ReadAllBytes(blob).AsSpan().IndexOf(data.AsSpan(0, 64)) >= 0);
        Assert.All(rt.Quarantine.Verify(), v => Assert.True(v.Ok));

        var restored = rt.Quarantine.Restore(e.Id);
        Assert.Equal(data, File.ReadAllBytes(restored));
        Assert.False(File.Exists(blob));
        Assert.Throws<InvalidOperationException>(() => rt.Quarantine.Restore(e.Id));
    }

    [Fact]
    public void Tampered_blob_is_detected()
    {
        var f = _env.File("t.bin", "contenido");
        using var rt = _env.Runtime();
        var e = rt.Quarantine.Isolate(f, FileHasher.Compute(f).Sha256, "prueba", null);
        var blob = Path.Combine(rt.Paths.Quarantine, e.BlobName);
        var bytes = File.ReadAllBytes(blob);
        bytes[^20] ^= 0x01;
        File.WriteAllBytes(blob, bytes);

        Assert.Contains(rt.Quarantine.Verify(), v => !v.Ok);
        Assert.ThrowsAny<CryptographicException>(() => rt.Quarantine.Restore(e.Id));
    }

    [Fact]
    public void Restore_refuses_to_overwrite_and_hash_mismatch_refuses_isolation()
    {
        var f = _env.File("a.bin", "uno");
        using var rt = _env.Runtime();
        Assert.Throws<InvalidOperationException>(() => rt.Quarantine.Isolate(f, new string('0', 64), "hash erróneo", null));
        Assert.True(File.Exists(f));

        var e = rt.Quarantine.Isolate(f, FileHasher.Compute(f).Sha256, "prueba", null);
        File.WriteAllText(f, "otro archivo con el mismo nombre");
        Assert.Throws<IOException>(() => rt.Quarantine.Restore(e.Id));
        var alt = rt.Quarantine.Restore(e.Id, Path.Combine(_env.Work, "restaurado.bin"));
        Assert.Equal("uno", File.ReadAllText(alt));
    }

    [Fact]
    public void Permanent_delete_removes_blob_and_marks_state()
    {
        var f = _env.File("d.bin", "borrar");
        using var rt = _env.Runtime();
        var e = rt.Quarantine.Isolate(f, FileHasher.Compute(f).Sha256, "prueba", null);
        rt.Quarantine.DeletePermanently(e.Id);
        Assert.False(File.Exists(Path.Combine(rt.Paths.Quarantine, e.BlobName)));
        Assert.Equal("Deleted", rt.Db.Operational.GetQuarantine(e.Id)!.State);
        Assert.Empty(rt.Quarantine.List());
    }

    public void Dispose() => _env.Dispose();
}
