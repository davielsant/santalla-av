using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;
using Santalla.Core.Models;
using Santalla.Engine.Hashing;

namespace Santalla.Engine.Heuristics;

/// <summary>
/// Verificación Authenticode (WinVerifyTrust) incrustada y por catálogo de Windows.
/// Una firma válida es una señal de confianza (peso negativo), no una lista blanca: el
/// RiskScorer no la aplica frente a detecciones fuertes (firmas, ClamAV, YARA de alta severidad).
/// </summary>
public sealed class DigitalSignatureEngine : PerFileEngine
{
    private static readonly string[] SignableExtensions = [".ps1", ".psm1", ".psd1", ".msi", ".cab", ".cat", ".vbs", ".js", ".wsf"];

    public override string Name => "Authenticode";
    protected override int Parallelism => 2;

    protected override IReadOnlyList<Finding> Analyze(ScanTarget t, CancellationToken ct)
    {
        if (!IsSignable(t)) return [];
        var (status, mode) = Verify(t.PhysicalPath);
        return status switch
        {
            0 => [Trust(mode, mode == "embedded" ? SignerOf(t.PhysicalPath) : "catálogo de Windows")],
            TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN => [],
            TRUST_E_BAD_DIGEST => [Bad("sig.tampered", 35, "Firma digital no coincide con el contenido (archivo modificado)", status)],
            CERT_E_REVOKED => [Bad("sig.revoked", 50, "Certificado de firma revocado", status)],
            CERT_E_UNTRUSTEDROOT or CERT_E_CHAINING or TRUST_E_EXPLICIT_DISTRUST =>
                [Bad("sig.untrusted", 10, "Firma con cadena de certificados no confiable", status)],
            CERT_E_EXPIRED => [Bad("sig.expired", 0, "Certificado de firma caducado (sin sello de tiempo)", status)],
            _ => [],
        };
    }

    private static bool IsSignable(ScanTarget t)
    {
        if (SignableExtensions.Contains(t.Extension)) return true;
        if (t.Hashes.Size < 64) return false;
        using var fs = FileHasher.OpenShared(t.PhysicalPath);
        return fs.ReadByte() == 'M' && fs.ReadByte() == 'Z';
    }

    private Finding Trust(string mode, string? signer) => new()
    {
        Engine = Name,
        Category = FindingCategory.DigitalSignature,
        RuleId = "sig.valid:" + mode,
        Weight = -30,
        Description = "Firma digital válida",
        Evidence = signer,
    };

    private Finding Bad(string id, int weight, string desc, int status) => new()
    {
        Engine = Name,
        Category = FindingCategory.DigitalSignature,
        RuleId = id,
        Weight = weight,
        Description = desc,
        Evidence = $"0x{status:X8}",
        ThreatName = weight > 0 ? "Heur.BadSignature" : null,
    };

    /// <summary>Devuelve (HRESULT, "embedded"|"catalog").</summary>
    public static (int Status, string Mode) Verify(string path)
    {
        var status = VerifyEmbedded(path);
        if (status is TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN)
        {
            var cat = VerifyCatalog(path);
            if (cat is not null) return (cat.Value, "catalog");
        }
        return (status, "embedded");
    }

    private static string? SignerOf(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // No hay sustituto de X509CertificateLoader para archivos firmados.
            using var cert = X509Certificate.CreateFromSignedFile(path);
#pragma warning restore SYSLIB0057
            using var c2 = new X509Certificate2(cert);
            return c2.GetNameInfo(X509NameType.SimpleName, false);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static int VerifyEmbedded(string path)
    {
        var pathPtr = Marshal.StringToHGlobalUni(path);
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = pathPtr };
        var fileInfoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, fileInfoPtr, false);
            return CallWinVerifyTrust(WTD_CHOICE_FILE, fileInfoPtr);
        }
        finally
        {
            Marshal.FreeHGlobal(fileInfoPtr);
            Marshal.FreeHGlobal(pathPtr);
        }
    }

    /// <summary>Busca el hash del archivo en los catálogos del sistema (archivos de Windows firmados por catálogo).</summary>
    private static int? VerifyCatalog(string path)
    {
        using var fs = FileHasher.OpenShared(path);
        foreach (var alg in new[] { "SHA256", null })
        {
            if (!CryptCATAdminAcquireContext2(out var admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) continue;
            try
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref size, null, 0);
                if (size == 0 || size > 64) continue;
                var hash = new byte[size];
                fs.Position = 0;
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, fs.SafeFileHandle, ref size, hash, 0)) continue;
                var catInfo = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, IntPtr.Zero);
                if (catInfo == IntPtr.Zero) continue;
                try
                {
                    var info = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                    if (!CryptCATCatalogInfoFromContext(catInfo, ref info, 0)) continue;
                    return VerifyCatalogMember(info.wszCatalogFile, path, Convert.ToHexString(hash), admin, hash);
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(admin, catInfo, 0);
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }
        return null;
    }

    private static int VerifyCatalogMember(string catalog, string member, string tag, IntPtr admin, byte[] hash)
    {
        var catPtr = Marshal.StringToHGlobalUni(catalog);
        var memberPtr = Marshal.StringToHGlobalUni(member);
        var tagPtr = Marshal.StringToHGlobalUni(tag);
        var hashPtr = Marshal.AllocHGlobal(hash.Length);
        var infoPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
        try
        {
            Marshal.Copy(hash, 0, hashPtr, hash.Length);
            var info = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = catPtr,
                pcwszMemberTag = tagPtr,
                pcwszMemberFilePath = memberPtr,
                pbCalculatedFileHash = hashPtr,
                cbCalculatedFileHash = (uint)hash.Length,
                hCatAdmin = admin,
            };
            Marshal.StructureToPtr(info, infoPtr, false);
            return CallWinVerifyTrust(WTD_CHOICE_CATALOG, infoPtr);
        }
        finally
        {
            Marshal.FreeHGlobal(infoPtr);
            Marshal.FreeHGlobal(hashPtr);
            Marshal.FreeHGlobal(tagPtr);
            Marshal.FreeHGlobal(memberPtr);
            Marshal.FreeHGlobal(catPtr);
        }
    }

    private static int CallWinVerifyTrust(uint unionChoice, IntPtr info)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = unionChoice,
            pInfoStruct = info,
            dwStateAction = WTD_STATEACTION_VERIFY,
            // Sin descargas de red durante el análisis.
            dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
        };
        var dataPtr = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_DATA>());
        var action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        try
        {
            Marshal.StructureToPtr(data, dataPtr, false);
            var result = WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);
            data = Marshal.PtrToStructure<WINTRUST_DATA>(dataPtr);
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            Marshal.StructureToPtr(data, dataPtr, true);
            WinVerifyTrust(IntPtr.Zero, ref action, dataPtr);
            return result;
        }
        finally
        {
            Marshal.FreeHGlobal(dataPtr);
        }
    }

    // ---------------- Interop ----------------

    private const int TRUST_E_NOSIGNATURE = unchecked((int)0x800B0100);
    private const int TRUST_E_SUBJECT_FORM_UNKNOWN = unchecked((int)0x800B0003);
    private const int TRUST_E_PROVIDER_UNKNOWN = unchecked((int)0x800B0001);
    private const int TRUST_E_BAD_DIGEST = unchecked((int)0x80096010);
    private const int TRUST_E_EXPLICIT_DISTRUST = unchecked((int)0x800B0111);
    private const int CERT_E_REVOKED = unchecked((int)0x800B010C);
    private const int CERT_E_UNTRUSTEDROOT = unchecked((int)0x800B0109);
    private const int CERT_E_CHAINING = unchecked((int)0x800B010A);
    private const int CERT_E_EXPIRED = unchecked((int)0x800B0101);

    private const uint WTD_UI_NONE = 2;
    private const uint WTD_REVOKE_NONE = 0;
    private const uint WTD_CHOICE_FILE = 1;
    private const uint WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1;
    private const uint WTD_STATEACTION_CLOSE = 2;
    private const uint WTD_CACHE_ONLY_URL_RETRIEVAL = 0x00001000;
    private static readonly Guid WINTRUST_ACTION_GENERIC_VERIFY_V2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        public IntPtr pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        public IntPtr pcwszCatalogFilePath;
        public IntPtr pcwszMemberTag;
        public IntPtr pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pInfoStruct;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string wszCatalogFile;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, IntPtr pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string? pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
