/** @file
  Project Mu RuntimeCryptLib compatibility extensions (GetCryptoOpCapability + HashAllByGuid).

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include "InternalCryptLib.h"
#include <Protocol/Hash.h>
#include <openssl/evp.h>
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
