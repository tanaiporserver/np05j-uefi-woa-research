/** @file
  Project Mu BaseCryptLib compatibility extensions over OpensslPkg:
    - HashAllByGuid
    - GetAuthenticodeHashAlgorithm
    - AuthenticodeVerifyEx
    - GetTrustAnchorX509FromAuthData
    - FreeTrustAnchorX509Cache
    - GetCryptoOpCapability

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "InternalCryptLib.h"

#include <Protocol/Hash.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/x509.h>
#include <openssl/pkcs7.h>

UINTN
EFIAPI
CmsGetSignerInfoNum (
  IN  CONST UINT8  *P7Data,
  IN  UINTN        P7Length
  )
{
  PKCS7                     *Pkcs7;
  CONST UINT8               *Temp;
  STACK_OF(PKCS7_SIGNER_INFO)  *Signers;
  int                       Num;

  if ((P7Data == NULL) || (P7Length == 0) || (P7Length > INT_MAX)) {
    return 0;
  }

  Temp  = P7Data;
  Pkcs7 = d2i_PKCS7 (NULL, &Temp, (int)P7Length);
  if ((Pkcs7 == NULL) || !PKCS7_type_is_signed (Pkcs7)) {
    if (Pkcs7 != NULL) {
      PKCS7_free (Pkcs7);
    }
    return 0;
  }

  Signers = PKCS7_get_signer_info (Pkcs7);
  Num     = (Signers != NULL) ? sk_PKCS7_SIGNER_INFO_num (Signers) : 0;
  PKCS7_free (Pkcs7);
  return (Num > 0) ? (UINTN)Num : 0;
}

BOOLEAN
EFIAPI
X509IsPublicKeySupported (
  IN CONST UINT8  *Cert,
  IN UINTN        CertSize
  )
{
  X509         *X509Cert;
  CONST UINT8  *Temp;
  EVP_PKEY     *Pkey;
  int          KeyId;
  BOOLEAN      Supported;

  if ((Cert == NULL) || (CertSize == 0) || (CertSize > INT_MAX)) {
    return FALSE;
  }

  Temp     = Cert;
  X509Cert = d2i_X509 (NULL, &Temp, (int)CertSize);
  if (X509Cert == NULL) {
    return FALSE;
  }

  Pkey      = X509_get0_pubkey (X509Cert);
  KeyId     = (Pkey != NULL) ? EVP_PKEY_base_id (Pkey) : NID_undef;
  Supported = (KeyId == EVP_PKEY_RSA) || (KeyId == EVP_PKEY_EC);
  X509_free (X509Cert);
  return Supported;
}

STATIC CONST UINT8  mCompatSpcIndirectOid[] = {
  0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04
};

EFI_STATUS
EFIAPI
HashAllByGuid (
  IN  CONST EFI_GUID  *HashType,
  IN  CONST VOID      *Buffer,
  IN  UINTN           BufferSize,
  OUT UINT8           *Digest,
  OUT UINTN           *DigestSize
  )
{
  if ((HashType == NULL) || (Buffer == NULL) || (Digest == NULL) || (DigestSize == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  if (CompareGuid (HashType, &gEfiHashAlgorithmSha256Guid)) {
    if (!Sha256HashAll (Buffer, BufferSize, Digest)) {
      return EFI_DEVICE_ERROR;
    }
    *DigestSize = SHA256_DIGEST_SIZE;
    return EFI_SUCCESS;
  }

  if (CompareGuid (HashType, &gEfiHashAlgorithmSha384Guid)) {
    if (!Sha384HashAll (Buffer, BufferSize, Digest)) {
      return EFI_DEVICE_ERROR;
    }
    *DigestSize = SHA384_DIGEST_SIZE;
    return EFI_SUCCESS;
  }

  if (CompareGuid (HashType, &gEfiHashAlgorithmSha512Guid)) {
    if (!Sha512HashAll (Buffer, BufferSize, Digest)) {
      return EFI_DEVICE_ERROR;
    }
    *DigestSize = SHA512_DIGEST_SIZE;
    return EFI_SUCCESS;
  }

  if (CompareGuid (HashType, &gEfiHashAlgorithmSha1Guid)) {
    if (!Sha1HashAll (Buffer, BufferSize, Digest)) {
      return EFI_DEVICE_ERROR;
    }
    *DigestSize = SHA1_DIGEST_SIZE;
    return EFI_SUCCESS;
  }

  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
GetAuthenticodeHashAlgorithm (
  IN  CONST UINT8  *AuthData,
  IN  UINTN        AuthDataSize,
  OUT EFI_GUID     *HashType
  )
{
  PKCS7        *Pkcs7;
  CONST UINT8  *Temp;
  CONST UINT8  *SpcOid;
  X509_ALGOR   *Alg;
  int          Nid;
  EFI_STATUS   Status;

  if ((AuthData == NULL) || (AuthDataSize == 0) || (AuthDataSize > INT_MAX) || (HashType == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  Status = EFI_UNSUPPORTED;
  Temp   = AuthData;
  Pkcs7  = d2i_PKCS7 (NULL, &Temp, (int)AuthDataSize);
  if (Pkcs7 == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (!PKCS7_type_is_signed (Pkcs7) || PKCS7_get_detached (Pkcs7) || (Pkcs7->d.sign == NULL) ||
      (Pkcs7->d.sign->contents == NULL) || (Pkcs7->d.sign->md_algs == NULL))
  {
    Status = EFI_INVALID_PARAMETER;
    goto Exit;
  }

  SpcOid = OBJ_get0_data (Pkcs7->d.sign->contents->type);
  if ((SpcOid == NULL) ||
      (OBJ_length (Pkcs7->d.sign->contents->type) != sizeof (mCompatSpcIndirectOid)) ||
      (CompareMem (SpcOid, mCompatSpcIndirectOid, sizeof (mCompatSpcIndirectOid)) != 0))
  {
    Status = EFI_INVALID_PARAMETER;
    goto Exit;
  }

  if (sk_X509_ALGOR_num (Pkcs7->d.sign->md_algs) < 1) {
    Status = EFI_INVALID_PARAMETER;
    goto Exit;
  }

  Alg = sk_X509_ALGOR_value (Pkcs7->d.sign->md_algs, 0);
  if ((Alg == NULL) || (Alg->algorithm == NULL)) {
    Status = EFI_INVALID_PARAMETER;
    goto Exit;
  }

  Nid = OBJ_obj2nid (Alg->algorithm);
  switch (Nid) {
    case NID_sha256:
      CopyGuid (HashType, &gEfiHashAlgorithmSha256Guid);
      Status = EFI_SUCCESS;
      break;
    case NID_sha384:
      CopyGuid (HashType, &gEfiHashAlgorithmSha384Guid);
      Status = EFI_SUCCESS;
      break;
    case NID_sha512:
      CopyGuid (HashType, &gEfiHashAlgorithmSha512Guid);
      Status = EFI_SUCCESS;
      break;
    case NID_sha1:
      CopyGuid (HashType, &gEfiHashAlgorithmSha1Guid);
      Status = EFI_SUCCESS;
      break;
    default:
      Status = EFI_UNSUPPORTED;
      break;
  }

Exit:
  PKCS7_free (Pkcs7);
  return Status;
}

STATIC
EFI_STATUS
BuildCertStackFromPkcs7 (
  IN  CONST UINT8  *AuthData,
  IN  UINTN        AuthDataSize,
  IN  CONST UINT8  *TrustedCert,
  IN  UINTN        CertSize,
  OUT UINT8        **CertChain,
  OUT UINTN        *CertChainSize
  )
{
  PKCS7        *Pkcs7;
  CONST UINT8  *Temp;
  STACK_OF(X509) *Certs;
  int          NumCerts;
  int          Idx;
  UINTN        TotalSize;
  UINT8        Count;
  UINT8        *Buf;
  UINT8        *Cursor;
  UINT8        *DerTmp;
  int          DerLen;
  UINT32       Len32;
  BOOLEAN      AnchorInStack;

  *CertChain     = NULL;
  *CertChainSize = 0;

  Temp  = AuthData;
  Pkcs7 = d2i_PKCS7 (NULL, &Temp, (int)AuthDataSize);
  if ((Pkcs7 == NULL) || !PKCS7_type_is_signed (Pkcs7) || (Pkcs7->d.sign == NULL)) {
    if (Pkcs7 != NULL) {
      PKCS7_free (Pkcs7);
    }
    return EFI_INVALID_PARAMETER;
  }

  Certs         = Pkcs7->d.sign->cert;
  NumCerts      = (Certs != NULL) ? sk_X509_num (Certs) : 0;
  TotalSize     = 1;
  Count         = 0;
  AnchorInStack = FALSE;

  for (Idx = 0; Idx < NumCerts && Count < 254; Idx++) {
    X509  *Cert = sk_X509_value (Certs, Idx);
    if (Cert == NULL) {
      continue;
    }
    DerLen = i2d_X509 (Cert, NULL);
    if (DerLen <= 0) {
      continue;
    }
    TotalSize += sizeof (UINT32) + (UINTN)DerLen;
    Count++;
  }

  if ((TrustedCert != NULL) && (CertSize > 0) && (Count < 255)) {
    TotalSize += sizeof (UINT32) + CertSize;
  }

  Buf = AllocatePool (TotalSize);
  if (Buf == NULL) {
    PKCS7_free (Pkcs7);
    return EFI_OUT_OF_RESOURCES;
  }

  Cursor = Buf + 1;
  Count  = 0;
  for (Idx = 0; Idx < NumCerts && Count < 254; Idx++) {
    X509  *Cert = sk_X509_value (Certs, Idx);
    if (Cert == NULL) {
      continue;
    }
    DerTmp = NULL;
    DerLen = i2d_X509 (Cert, &DerTmp);
    if ((DerLen <= 0) || (DerTmp == NULL)) {
      continue;
    }
    if ((TrustedCert != NULL) && ((UINTN)DerLen == CertSize) && (CompareMem (DerTmp, TrustedCert, CertSize) == 0)) {
      AnchorInStack = TRUE;
    }
    Len32 = (UINT32)DerLen;
    CopyMem (Cursor, &Len32, sizeof (UINT32));
    Cursor += sizeof (UINT32);
    CopyMem (Cursor, DerTmp, (UINTN)DerLen);
    Cursor += (UINTN)DerLen;
    OPENSSL_free (DerTmp);
    Count++;
  }

  if (!AnchorInStack && (TrustedCert != NULL) && (CertSize > 0) && (Count < 255)) {
    Len32 = (UINT32)CertSize;
    CopyMem (Cursor, &Len32, sizeof (UINT32));
    Cursor += sizeof (UINT32);
    CopyMem (Cursor, TrustedCert, CertSize);
    Cursor += CertSize;
    Count++;
  }

  Buf[0]         = Count;
  *CertChain     = Buf;
  *CertChainSize = (UINTN)(Cursor - Buf);
  PKCS7_free (Pkcs7);
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
AuthenticodeVerifyEx (
  IN  CONST UINT8  *AuthData,
  IN  UINTN        AuthDataSize,
  IN  CONST UINT8  *TrustedCert,
  IN  UINTN        CertSize,
  IN  CONST UINT8  *ImageHash,
  IN  UINTN        HashSize,
  OUT UINT8        **CertChain      OPTIONAL,
  OUT UINTN        *CertChainSize   OPTIONAL
  )
{
  if ((CertChain != NULL)) {
    *CertChain = NULL;
  }
  if ((CertChainSize != NULL)) {
    *CertChainSize = 0;
  }

  if ((AuthData == NULL) || (TrustedCert == NULL) || (ImageHash == NULL)) {
    return EFI_INVALID_PARAMETER;
  }

  if (!AuthenticodeVerify (AuthData, AuthDataSize, TrustedCert, CertSize, ImageHash, HashSize)) {
    return EFI_SECURITY_VIOLATION;
  }

  if ((CertChain != NULL) && (CertChainSize != NULL)) {
    return BuildCertStackFromPkcs7 (AuthData, AuthDataSize, TrustedCert, CertSize, CertChain, CertChainSize);
  }

  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
GetTrustAnchorX509FromAuthData (
  IN OUT VOID          **CacheHandle  OPTIONAL,
  IN  CONST EFI_GUID   *TbsHashAlgorithm,
  IN  CONST UINT8      *TbsCertHash,
  IN  UINTN            TbsCertHashSize,
  IN  CONST UINT8      *AuthData,
  IN  UINTN            AuthDataSize,
  OUT UINT8            **TrustAnchorX509,
  OUT UINTN            *TrustAnchorX509Size
  )
{
  PKCS7        *Pkcs7;
  CONST UINT8  *Temp;
  STACK_OF(X509) *Certs;
  int          NumCerts;
  int          Idx;
  UINT8        Digest[64];
  UINTN        DigestSize;
  EFI_STATUS   Status;

  if ((TrustAnchorX509 != NULL)) {
    *TrustAnchorX509 = NULL;
  }
  if ((TrustAnchorX509Size != NULL)) {
    *TrustAnchorX509Size = 0;
  }

  if ((TbsHashAlgorithm == NULL) || (TbsCertHash == NULL) || (TbsCertHashSize == 0) ||
      (AuthData == NULL) || (AuthDataSize == 0) || (AuthDataSize > INT_MAX) ||
      (TrustAnchorX509 == NULL) || (TrustAnchorX509Size == NULL))
  {
    return EFI_INVALID_PARAMETER;
  }

  Temp  = AuthData;
  Pkcs7 = d2i_PKCS7 (NULL, &Temp, (int)AuthDataSize);
  if ((Pkcs7 == NULL) || !PKCS7_type_is_signed (Pkcs7) || (Pkcs7->d.sign == NULL) || (Pkcs7->d.sign->cert == NULL)) {
    if (Pkcs7 != NULL) {
      PKCS7_free (Pkcs7);
    }
    return EFI_NOT_FOUND;
  }

  Certs    = Pkcs7->d.sign->cert;
  NumCerts = sk_X509_num (Certs);
  Status   = EFI_NOT_FOUND;

  for (Idx = 0; Idx < NumCerts; Idx++) {
    X509   *Cert   = sk_X509_value (Certs, Idx);
    UINT8  *DerTmp = NULL;
    int    DerLen;
    UINT8  *Tbs    = NULL;
    UINTN  TbsSize = 0;

    if (Cert == NULL) {
      continue;
    }
    DerLen = i2d_X509 (Cert, &DerTmp);
    if ((DerLen <= 0) || (DerTmp == NULL)) {
      continue;
    }

    if (X509GetTBSCert (DerTmp, (UINTN)DerLen, &Tbs, &TbsSize)) {
      DigestSize = sizeof (Digest);
      if (!EFI_ERROR (HashAllByGuid (TbsHashAlgorithm, Tbs, TbsSize, Digest, &DigestSize)) &&
          (DigestSize == TbsCertHashSize) &&
          (CompareMem (Digest, TbsCertHash, TbsCertHashSize) == 0))
      {
        UINT8  *Copy = AllocateCopyPool ((UINTN)DerLen, DerTmp);
        OPENSSL_free (DerTmp);
        if (Copy == NULL) {
          Status = EFI_OUT_OF_RESOURCES;
        } else {
          *TrustAnchorX509     = Copy;
          *TrustAnchorX509Size = (UINTN)DerLen;
          Status               = EFI_SUCCESS;
        }
        break;
      }
    }
    OPENSSL_free (DerTmp);
  }

  PKCS7_free (Pkcs7);
  return Status;
}

VOID
EFIAPI
FreeTrustAnchorX509Cache (
  IN  VOID  *CacheHandle  OPTIONAL
  )
{
  (VOID)CacheHandle;
}

EFI_STATUS
EFIAPI
GetCryptoOpCapability (
  IN  CONST EFI_GUID            *OpIdGuid,
  OUT BASE_CRYPT_OP_CAPABILITY  **Capabilities,
  OUT UINTN                     *CapabilityCount
  )
{
  if (Capabilities != NULL) {
    *Capabilities = NULL;
  }
  if (CapabilityCount != NULL) {
    *CapabilityCount = 0;
  }
  if ((OpIdGuid == NULL) || (Capabilities == NULL) || (CapabilityCount == NULL)) {
    return EFI_INVALID_PARAMETER;
  }
  return EFI_NOT_FOUND;
}
