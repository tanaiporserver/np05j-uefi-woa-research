/** @file
  Np05jGpuDiag.h — Internal UEFI protocol & Windows-readable RT var schema
  for Adreno 830v2 prep telemetry and dynamic ACPI GUOK gating.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/
#ifndef __NP05J_GPU_DIAG_H__
#define __NP05J_GPU_DIAG_H__

#include <Uefi.h>

#define NP05J_GPU_DIAG_MAGIC     0x50474A4EU /* 'NJGP' */
#define NP05J_GPU_DIAG_VERSION   1U
#define NP05J_GPU_DIAG_REVISION  0x00010000ULL

#define NP05J_GPU_DIAG_VAR_NAME  L"Np05jGpuDiag"

typedef struct {
  UINT32 Magic;
  UINT32 Version;
  UINT32 PrepAttempted;
  UINT32 UefiToolSkipped;
  UINT32 CxEnabled;
  UINT32 SmmuGdsOk;
  UINT32 SmmuGdsTotal;
  UINT32 ClksOk;
  UINT32 ClksTotal;
  UINT32 GmuFreqHz;
  UINT32 AcpiGated;
  UINT32 Reserved;
} NP05J_GPU_DIAG_DATA;

typedef struct _NP05J_GPU_DIAG_PROTOCOL NP05J_GPU_DIAG_PROTOCOL;

typedef EFI_STATUS (EFIAPI *NP05J_GPU_ENSURE_PREPARED) (
  IN NP05J_GPU_DIAG_PROTOCOL *This
  );

typedef EFI_STATUS (EFIAPI *NP05J_GPU_PUBLISH_VAR) (
  IN NP05J_GPU_DIAG_PROTOCOL *This
  );

struct _NP05J_GPU_DIAG_PROTOCOL {
  UINT64                     Revision;
  NP05J_GPU_DIAG_DATA       *Diag;
  NP05J_GPU_ENSURE_PREPARED  EnsurePrepared;
  NP05J_GPU_PUBLISH_VAR      PublishVar;
};

extern EFI_GUID gNp05jGpuDiagProtocolGuid;

#endif /* __NP05J_GPU_DIAG_H__ */
