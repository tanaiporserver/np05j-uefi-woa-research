/*
 * CmdDbResolver.h — SM8750 CMD_DB Parser (ARC=3, VRM=4, BCM=5 + bcm_db Aux)
 */
#ifndef NP05J_CMD_DB_RESOLVER_H
#define NP05J_CMD_DB_RESOLVER_H

#include "Np05jPepTypes.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _NP05J_BCM_DB_AUX {
    uint32_t BwUnit;
    uint16_t BcmPort;
    uint8_t  ClkId;
    uint8_t  Reserved;
} NP05J_BCM_DB_AUX;

typedef struct _NP05J_CMD_DB_ENTRY {
    char             Name[9];
    uint8_t          SlvId;
    uint16_t         AuxLen;
    uint32_t         Addr;
    uint32_t         Priority0;
    uint32_t         Priority1;
    NP05J_BCM_DB_AUX BcmAux;
    bool             HasBcmAux;
    uint16_t         ArcLevels[16];
    uint8_t          ArcLevelCount;
    bool             HasArcAux;
} NP05J_CMD_DB_ENTRY;

typedef struct _NP05J_CMD_DB_CTX {
    const uint8_t *Base;
    uint32_t       Size;
    uint32_t       Version;
    uint32_t       Magic;
    bool           Valid;
} NP05J_CMD_DB_CTX;

int NpCmdDbInit(NP05J_CMD_DB_CTX *Ctx, const void *Base, uint32_t Size);
int NpCmdDbLookup(
    const NP05J_CMD_DB_CTX *Ctx,
    uint8_t                 SlvId,
    const char             *Name,
    NP05J_CMD_DB_ENTRY     *OutEntry);
uint32_t NpCmdDbLookupAddr(
    const NP05J_CMD_DB_CTX *Ctx,
    uint8_t                 SlvId,
    const char             *Name);
uint32_t NpCmdDbCountEntries(const NP05J_CMD_DB_CTX *Ctx, uint8_t SlvId);
int NpCmdDbResolveArcCorner(
    const NP05J_CMD_DB_CTX *Ctx,
    const char             *Name,
    uint16_t                MinVlvl,
    uint32_t               *OutAddr,
    uint32_t               *OutArcIdx,
    uint16_t               *OutVlvl);

#ifdef __cplusplus
}
#endif

#endif /* NP05J_CMD_DB_RESOLVER_H */
