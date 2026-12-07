using System.Security.Cryptography;
using System.Text;

namespace Santalla.IntelManager.Packaging;

/// <summary>
/// Clave de firma de paquetes (ECDSA P-256). La privada se guarda cifrada con DPAPI de usuario en el
/// equipo de firma y nunca se distribuye; la pública (PEM) se incorpora a la configuración del cliente.
/// En producción debería residir en un HSM o token (fase 4).
/// </summary>
public sealed class SigningKeys(string keyDir)
{
    private static readonly byte[] Entropy = Encoding.UTF8.GetBytes("Santalla.PackageSigning.v1");
    private string PrivateFile => Path.Combine(keyDir, "signing-private.dpapi");
    public string PublicFile => Path.Combine(keyDir, "signing-public.pem");
    public bool Exists => File.Exists(PrivateFile) && File.Exists(PublicFile);

    public string Generate(bool overwrite = false)
    {
        if (Exists && !overwrite) throw new InvalidOperationException("Ya existe una clave de firma; use --force para reemplazarla (los clientes necesitarán la nueva clave pública)");
        Directory.CreateDirectory(keyDir);
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var priv = key.ExportPkcs8PrivateKey();
        try
        {
            File.WriteAllBytes(PrivateFile, ProtectedData.Protect(priv, Entropy, DataProtectionScope.CurrentUser));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(priv);
        }
        var pub = key.ExportSubjectPublicKeyInfoPem();
        File.WriteAllText(PublicFile, pub);
        return pub;
    }

    public ECDsa LoadPrivate()
    {
        if (!File.Exists(PrivateFile)) throw new InvalidOperationException("No hay clave de firma; ejecute 'santalla intel keygen'");
        var priv = ProtectedData.Unprotect(File.ReadAllBytes(PrivateFile), Entropy, DataProtectionScope.CurrentUser);
        try
        {
            var key = ECDsa.Create();
            key.ImportPkcs8PrivateKey(priv, out _);
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(priv);
        }
    }

    public string PublicPem => File.ReadAllText(PublicFile);
}
