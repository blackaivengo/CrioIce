using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CrioIce.Core;

/// <summary>What Windows said about a file's Authenticode signature.</summary>
public enum SignatureState
{
    /// <summary>Signed, the file unchanged since, by a certificate Windows trusts.</summary>
    Valid,

    /// <summary>No signature in the file and none in a Windows catalog.</summary>
    NotSigned,

    /// <summary>Signed, but the file changed after it was signed.</summary>
    Tampered,

    /// <summary>The signing certificate expired, and the signature has no time stamp from before that.</summary>
    Expired,

    /// <summary>The signing certificate was revoked.</summary>
    Revoked,

    /// <summary>Signed by a certificate whose root Windows does not trust (self-signed, for example).</summary>
    UntrustedRoot,

    /// <summary>Signed, but the publisher or certificate is explicitly distrusted on this PC.</summary>
    Distrusted,

    /// <summary>Any other problem with the signature.</summary>
    Invalid,
}

/// <summary>Where a file's signature is kept.</summary>
public enum SignatureKind
{
    None,

    /// <summary>Inside the file itself.</summary>
    Embedded,

    /// <summary>In a Windows security catalog (.cat) that lists the file's hash: how most of Windows is signed.</summary>
    Catalog,
}

/// <summary>A file's signature in detail: the verdict and, when there is one, the signing certificate.</summary>
public sealed record SignatureInfo(
    SignatureState State,
    SignatureKind Kind = SignatureKind.None,
    int Result = 0,
    string? Signer = null,
    string? Organization = null,
    string? Issuer = null,
    DateTime? ValidFromUtc = null,
    DateTime? ValidToUtc = null,
    string? Thumbprint = null,
    string? CatalogFile = null)
{
    public static SignatureInfo NotSigned { get; } = new(SignatureState.NotSigned);

    public bool IsValid => State == SignatureState.Valid;

    /// <summary>The verdict for a WinVerifyTrust result (an HRESULT).</summary>
    public static SignatureState StateOf(int result) => unchecked((uint)result) switch
    {
        0 => SignatureState.Valid,
        0x800B0100 or 0x800B0003 => SignatureState.NotSigned,   // TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_FORM_UNKNOWN
        0x80096010 => SignatureState.Tampered,                  // TRUST_E_BAD_DIGEST
        0x800B0101 => SignatureState.Expired,                   // CERT_E_EXPIRED
        0x800B010C => SignatureState.Revoked,                   // CERT_E_REVOKED
        0x800B0109 => SignatureState.UntrustedRoot,             // CERT_E_UNTRUSTEDROOT
        0x800B0111 => SignatureState.Distrusted,                // TRUST_E_EXPLICIT_DISTRUST
        _ => SignatureState.Invalid,
    };
}

/// <summary>Reads a file's signature. An interface so the logic can be tested without real signatures.</summary>
public interface ISignatureReader
{
    SignatureInfo Describe(string path);
}

/// <summary>
/// Reads Authenticode signatures with WinVerifyTrust (no network: cached revocation data only).
/// A file without a signature of its own is looked up in the Windows security catalogs by its
/// hash; if a catalog lists it, the catalog's signature is the file's signature.
/// </summary>
public sealed partial class AuthenticodeSignatures : ISignatureReader
{
    private const uint WtdUiNone = 2;
    private const uint WtdRevokeNone = 0;
    private const uint WtdChoiceFile = 1;
    private const uint WtdStateActionVerify = 1;
    private const uint WtdStateActionClose = 2;
    private const uint WtdCacheOnlyUrlRetrieval = 0x1000;

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private static readonly Guid DriverActionVerify = new("F750E6C3-38EE-11d1-85E5-00C04FC295EE");

    public SignatureInfo Describe(string path)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        var result = TrustResult(path);
        var state = SignatureInfo.StateOf(result);
        if (state != SignatureState.NotSigned)
        {
            return WithSigner(new SignatureInfo(state, SignatureKind.Embedded, result), path);
        }

        // Newer catalogs list SHA-256 hashes, older ones SHA-1.
        var catalog = CatalogFor(path, "SHA256") ?? CatalogFor(path, null);
        if (catalog is null)
        {
            return new SignatureInfo(SignatureState.NotSigned, SignatureKind.None, result);
        }

        var catalogResult = TrustResult(catalog);
        var catalogState = SignatureInfo.StateOf(catalogResult);
        if (catalogState == SignatureState.NotSigned)
        {
            catalogState = SignatureState.Invalid;   // a catalog without a signature vouches for nothing
        }

        return WithSigner(new SignatureInfo(catalogState, SignatureKind.Catalog, catalogResult, CatalogFile: catalog), catalog);
    }

    private static SignatureInfo WithSigner(SignatureInfo info, string signedFile)
    {
        using var signer = Signer(signedFile);
        if (signer is null)
        {
            return info;
        }

        var name = signer.GetNameInfo(X509NameType.SimpleName, forIssuer: false);
        var organization = signer.SubjectName.EnumerateRelativeDistinguishedNames()
            .Where(n => !n.HasMultipleElements && n.GetSingleElementType().Value == "2.5.4.10")   // O=
            .Select(n => n.GetSingleElementValue())
            .FirstOrDefault();
        return info with
        {
            Signer = string.IsNullOrWhiteSpace(name) ? signer.Subject : name,
            Organization = organization,
            Issuer = signer.GetNameInfo(X509NameType.SimpleName, forIssuer: true),
            ValidFromUtc = signer.NotBefore.ToUniversalTime(),
            ValidToUtc = signer.NotAfter.ToUniversalTime(),
            Thumbprint = signer.Thumbprint,
        };
    }

    private static X509Certificate2? Signer(string path)
    {
        try
        {
            // X509CertificateLoader has no way to read an Authenticode signer, so this API stays.
#pragma warning disable SYSLIB0057
            using var signed = X509Certificate.CreateFromSignedFile(path);
            return new X509Certificate2(signed);
#pragma warning restore SYSLIB0057
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    /// <summary>WinVerifyTrust's answer for the file's embedded signature: 0 when valid, otherwise an HRESULT.</summary>
    private static unsafe int TrustResult(string path)
    {
        fixed (char* file = path)
        {
            var fileInfo = new WintrustFileInfo
            {
                CbStruct = (uint)sizeof(WintrustFileInfo),
                FilePath = file,
            };
            var data = new WintrustData
            {
                CbStruct = (uint)sizeof(WintrustData),
                UiChoice = WtdUiNone,
                RevocationChecks = WtdRevokeNone,
                UnionChoice = WtdChoiceFile,
                File = &fileInfo,
                StateAction = WtdStateActionVerify,
                ProvFlags = WtdCacheOnlyUrlRetrieval,
            };
            var action = GenericVerifyV2;
            var result = WinVerifyTrust(-1, &action, &data);
            data.StateAction = WtdStateActionClose;
            _ = WinVerifyTrust(-1, &action, &data);
            return result;
        }
    }

    /// <summary>The path of the Windows catalog that lists this file's hash, or null when none does.</summary>
    private static unsafe string? CatalogFor(string path, string? hashAlgorithm)
    {
        var subsystem = DriverActionVerify;
        if (!CryptCATAdminAcquireContext2(out var admin, &subsystem, hashAlgorithm, 0, 0))
        {
            return null;
        }

        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var hash = new byte[64];
            var size = (uint)hash.Length;
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, file.DangerousGetHandle(), ref size, hash, 0))
            {
                return null;
            }

            var found = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, null);
            if (found == 0)
            {
                return null;
            }

            try
            {
                var catalog = new CatalogInfo { CbStruct = (uint)sizeof(CatalogInfo) };
                return CryptCATCatalogInfoFromContext(found, &catalog, 0) ? new string(catalog.CatalogFile) : null;
            }
            finally
            {
                _ = CryptCATAdminReleaseCatalogContext(admin, found, 0);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
        finally
        {
            _ = CryptCATAdminReleaseContext(admin, 0);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WintrustFileInfo
    {
        public uint CbStruct;
        public char* FilePath;
        public nint File;
        public nint KnownSubject;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WintrustData
    {
        public uint CbStruct;
        public nint PolicyCallbackData;
        public nint SipClientData;
        public uint UiChoice;
        public uint RevocationChecks;
        public uint UnionChoice;
        public WintrustFileInfo* File;
        public uint StateAction;
        public nint StateData;
        public nint UrlReference;
        public uint ProvFlags;
        public uint UiContext;
        public nint SignatureSettings;
    }

    /// <summary>mscat.h CATALOG_INFO.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct CatalogInfo
    {
        public uint CbStruct;
        public fixed char CatalogFile[260];
    }

    [LibraryImport("wintrust.dll")]
    private static unsafe partial int WinVerifyTrust(nint window, Guid* action, WintrustData* data);

    [LibraryImport("wintrust.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CryptCATAdminAcquireContext2(out nint admin, Guid* subsystem, string? hashAlgorithm, nint strongHashPolicy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, nint file, ref uint hashSize, byte[] hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    private static unsafe partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte[] hash, uint hashSize, uint flags, nint* previous);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CryptCATCatalogInfoFromContext(nint catalog, CatalogInfo* info, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);
}
