using System.Buffers.Binary;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Santalla.Core.Abstractions;
using Santalla.Core.Config;
using Santalla.Core.Models;
using Santalla.Data;

namespace Santalla.Quarantine;

/// <summary>
/// Cuarentena cifrada. Cada archivo se guarda como blob <c>.sqf</c> cifrado con AES-256-GCM por
/// bloques (clave aleatoria protegida con DPAPI), en un directorio con ACL restringida. El contenido
/// nunca existe en claro dentro de la cuarentena, por lo que no puede ejecutarse desde allí.
/// </summary>
public sealed class QuarantineVault : IQuarantine
{
    private static readonly byte[] Magic = "SQF1"u8.ToArray();
    private const int ChunkSize = 1024 * 1024;
    private const int TagSize = 16;

    private readonly string _dir;
    private readonly OperationalStore _store;
    private readonly ISantallaLog _log;
    private readonly Lazy<byte[]> _key;

    public QuarantineVault(SantallaPaths paths, OperationalStore store, ISantallaLog log)
    {
        _dir = paths.Quarantine;
        _store = store;
        _log = log;
        Directory.CreateDirectory(_dir);
        AclDescription = RestrictAcl(_dir);
        _key = new Lazy<byte[]>(LoadOrCreateKey);
    }

    public string AclDescription { get; }

    public QuarantineEntry Isolate(string path, string sha256, string reason, string? threatName)
    {
        path = Path.GetFullPath(path);
        if (!File.Exists(path)) throw new FileNotFoundException("No existe el archivo a aislar", path);
        if (path.StartsWith(_dir, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException("El archivo ya está en la cuarentena");

        var blobName = $"{Guid.NewGuid():N}.sqf";
        var blobPath = Path.Combine(_dir, blobName);
        long size;
        string actualSha;
        using (var src = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
        {
            size = src.Length;
            actualSha = Encrypt(src, blobPath);
        }
        if (!actualSha.Equals(sha256, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(blobPath);
            throw new InvalidOperationException($"El archivo cambió durante el análisis (SHA-256 {actualSha} ≠ {sha256}); no se aísla");
        }
        // Verificación de lectura antes de retirar el original.
        if (!DecryptToHash(blobPath).Equals(actualSha, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(blobPath);
            throw new InvalidOperationException("La verificación del blob de cuarentena falló; el original se conserva");
        }

        try
        {
            File.SetAttributes(path, FileAttributes.Normal);
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            File.Delete(blobPath);
            throw new IOException($"No se pudo retirar el original ({ex.Message}); el archivo sigue en su sitio", ex);
        }

        var entry = new QuarantineEntry
        {
            OriginalPath = path,
            Sha256 = actualSha,
            Size = size,
            BlobName = blobName,
            Reason = reason,
            ThreatName = threatName,
            QuarantinedAt = DateTimeOffset.UtcNow,
        };
        var id = _store.AddQuarantine(entry, AclDescription);
        _log.Audit("QUARANTINE", $"id={id} sha256={actualSha} path=\"{path}\" threat={threatName} reason=\"{reason}\"");
        return entry with { Id = id };
    }

    /// <summary>Restauración controlada: verifica integridad y no sobrescribe salvo petición expresa.</summary>
    public string Restore(long id, string? alternatePath = null, bool overwrite = false)
    {
        var e = _store.GetQuarantine(id) ?? throw new KeyNotFoundException($"Entrada de cuarentena {id} inexistente");
        if (e.State != "Quarantined") throw new InvalidOperationException($"La entrada {id} está en estado {e.State}");
        var target = Path.GetFullPath(alternatePath ?? e.OriginalPath);
        // Un proceso privilegiado no debe escribir a través de enlaces que un usuario haya colocado en la ruta.
        if (Core.PathSecurity.ValidateWriteTarget(target) is { } bad) throw new IOException($"Destino de restauración rechazado: {bad}");
        if (File.Exists(target) && !overwrite) throw new IOException($"Ya existe {target}; use la opción de sobrescribir o una ruta alternativa");

        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        var tmp = target + $".restore-{Guid.NewGuid():N}";
        string sha;
        using (var dst = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write))
            sha = Decrypt(Path.Combine(_dir, e.BlobName), dst);
        if (!sha.Equals(e.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            File.Delete(tmp);
            throw new CryptographicException("El contenido restaurado no coincide con el SHA-256 original");
        }
        File.Move(tmp, target, overwrite);
        File.Delete(Path.Combine(_dir, e.BlobName));
        _store.SetQuarantineState(id, "Restored");
        _log.Audit("RESTORE", $"id={id} sha256={e.Sha256} to=\"{target}\"");
        return target;
    }

    /// <summary>Eliminación definitiva (solo por acción explícita del usuario).</summary>
    public void DeletePermanently(long id)
    {
        var e = _store.GetQuarantine(id) ?? throw new KeyNotFoundException($"Entrada de cuarentena {id} inexistente");
        if (e.State != "Quarantined") throw new InvalidOperationException($"La entrada {id} está en estado {e.State}");
        var blob = Path.Combine(_dir, e.BlobName);
        if (File.Exists(blob))
        {
            // Sobrescritura best-effort antes de borrar (el contenido ya está cifrado).
            var len = new FileInfo(blob).Length;
            using (var fs = new FileStream(blob, FileMode.Open, FileAccess.Write))
            {
                var zeros = new byte[Math.Min(len, ChunkSize)];
                for (long w = 0; w < len; w += zeros.Length) fs.Write(zeros, 0, (int)Math.Min(zeros.Length, len - w));
            }
            File.Delete(blob);
        }
        _store.SetQuarantineState(id, "Deleted");
        _log.Audit("DELETE", $"id={id} sha256={e.Sha256} path=\"{e.OriginalPath}\"");
    }

    public IReadOnlyList<QuarantineEntry> List(bool includeRestored = false) => _store.ListQuarantine(includeRestored);

    /// <summary>Comprueba que cada blob existe y descifra con el hash registrado.</summary>
    public IReadOnlyList<(long Id, bool Ok, string Detail)> Verify()
    {
        var list = new List<(long, bool, string)>();
        foreach (var e in List())
        {
            var blob = Path.Combine(_dir, e.BlobName);
            if (!File.Exists(blob)) { list.Add((e.Id, false, "blob ausente")); continue; }
            try
            {
                var sha = DecryptToHash(blob);
                list.Add((e.Id, sha == e.Sha256, sha == e.Sha256 ? "ok" : "hash distinto"));
            }
            catch (CryptographicException ex)
            {
                list.Add((e.Id, false, "manipulado o clave incorrecta: " + ex.Message));
            }
        }
        return list;
    }

    // ---------------- Cifrado por bloques ----------------
    // Formato: "SQF1" | prefijo nonce (8) | bloques [len u32 BE | cifrado | tag(16)].
    // Nonce = prefijo || índice (u32 BE). AAD = cabecera || índice || final, evita reordenar o truncar.

    private string Encrypt(Stream src, string blobPath)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var aes = new AesGcm(_key.Value, TagSize);
        var prefix = RandomNumberGenerator.GetBytes(8);
        using var dst = new FileStream(blobPath, FileMode.CreateNew, FileAccess.Write);
        dst.Write(Magic);
        dst.Write(prefix);

        var plain = new byte[ChunkSize];
        var next = new byte[ChunkSize];
        var cipher = new byte[ChunkSize];
        var tag = new byte[TagSize];
        var lenBuf = new byte[4];
        var n = ReadFull(src, plain);
        uint index = 0;
        while (true)
        {
            var nextN = n == ChunkSize ? ReadFull(src, next) : 0;
            var final = nextN == 0;
            sha.AppendData(plain, 0, n);
            aes.Encrypt(Nonce(prefix, index), plain.AsSpan(0, n), cipher.AsSpan(0, n), tag, Aad(prefix, index, final));
            BinaryPrimitives.WriteUInt32BigEndian(lenBuf, (uint)n);
            dst.Write(lenBuf);
            dst.Write(cipher, 0, n);
            dst.Write(tag);
            if (final) break;
            (plain, next) = (next, plain);
            n = nextN;
            index++;
        }
        dst.Flush(true);
        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    private string DecryptToHash(string blobPath) => Decrypt(blobPath, Stream.Null);

    private string Decrypt(string blobPath, Stream output)
    {
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        using var aes = new AesGcm(_key.Value, TagSize);
        using var src = new FileStream(blobPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var header = new byte[12];
        if (ReadFull(src, header) != 12 || !header.AsSpan(0, 4).SequenceEqual(Magic))
            throw new CryptographicException("Cabecera de cuarentena inválida");
        var prefix = header[4..];
        var lenBuf = new byte[4];
        var tag = new byte[TagSize];
        var cipher = new byte[ChunkSize];
        var plain = new byte[ChunkSize];
        for (uint index = 0; ; index++)
        {
            if (ReadFull(src, lenBuf) != 4) throw new CryptographicException("Blob truncado");
            var n = (int)BinaryPrimitives.ReadUInt32BigEndian(lenBuf);
            if (n > ChunkSize || ReadFull(src, cipher.AsSpan(0, n)) != n || ReadFull(src, tag) != TagSize)
                throw new CryptographicException("Blob truncado o corrupto");
            var final = src.Position == src.Length;
            aes.Decrypt(Nonce(prefix, index), cipher.AsSpan(0, n), tag, plain.AsSpan(0, n), Aad(prefix, index, final));
            sha.AppendData(plain, 0, n);
            output.Write(plain, 0, n);
            if (final) break;
        }
        return Convert.ToHexStringLower(sha.GetHashAndReset());
    }

    private static byte[] Nonce(byte[] prefix, uint index)
    {
        var nonce = new byte[12];
        prefix.CopyTo(nonce, 0);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(8), index);
        return nonce;
    }

    private static byte[] Aad(byte[] prefix, uint index, bool final)
    {
        var aad = new byte[4 + 8 + 4 + 1];
        Magic.CopyTo(aad, 0);
        prefix.CopyTo(aad, 4);
        BinaryPrimitives.WriteUInt32BigEndian(aad.AsSpan(12), index);
        aad[16] = final ? (byte)1 : (byte)0;
        return aad;
    }

    private static int ReadFull(Stream s, Span<byte> buf)
    {
        var total = 0;
        while (total < buf.Length)
        {
            var n = s.Read(buf[total..]);
            if (n == 0) break;
            total += n;
        }
        return total;
    }

    // ---------------- Clave y permisos ----------------

    private byte[] LoadOrCreateKey()
    {
        var keyFile = Path.Combine(_dir, "vault.key");
        var scope = IsAdministrator() ? DataProtectionScope.LocalMachine : DataProtectionScope.CurrentUser;
        var entropy = Encoding.UTF8.GetBytes("Santalla.Quarantine.v1");
        if (File.Exists(keyFile))
        {
            var blob = File.ReadAllBytes(keyFile);
            // El primer byte indica el ámbito DPAPI con el que se creó.
            var storedScope = (DataProtectionScope)blob[0];
            return ProtectedData.Unprotect(blob[1..], entropy, storedScope);
        }
        var key = RandomNumberGenerator.GetBytes(32);
        var protectedKey = ProtectedData.Protect(key, entropy, scope);
        File.WriteAllBytes(keyFile, [(byte)scope, .. protectedKey]);
        _log.Audit("QUARANTINE_KEY_CREATED", $"scope={scope}");
        return key;
    }

    public static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>
    /// Elimina la herencia y deja acceso solo a SYSTEM y Administradores (o al usuario actual si no
    /// hay privilegios). Así procesos normales de otros usuarios no pueden leer ni alterar la cuarentena.
    /// </summary>
    private string RestrictAcl(string dir)
    {
        try
        {
            var info = new DirectoryInfo(dir);
            var sec = new DirectorySecurity();
            sec.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            sec.AddAccessRule(new FileSystemAccessRule(system, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
            string description;
            if (IsAdministrator())
            {
                var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
                sec.AddAccessRule(new FileSystemAccessRule(admins, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                description = "SYSTEM+Administrators";
            }
            else
            {
                using var me = WindowsIdentity.GetCurrent();
                sec.AddAccessRule(new FileSystemAccessRule(me.User!, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                description = "SYSTEM+CurrentUser";
            }
            info.SetAccessControl(sec);
            return description;
        }
        catch (UnauthorizedAccessException) when (!IsAdministrator())
        {
            // Instalación con servicio: la carpeta ya pertenece a SYSTEM+Administradores (lo correcto).
            _log.Info("Cuarentena protegida por el servicio; gestionarla requiere ejecutar como administrador");
            return "service";
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
            _log.Warn("No se pudo restringir la ACL de la cuarentena: " + ex.Message);
            return "inherited";
        }
    }
}
