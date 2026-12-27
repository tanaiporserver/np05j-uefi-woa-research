/*
 * CmdDbResolver.c — SM8750 CMD_DB Binary Table Resolver
 * Header = 144 B (Version(4)+Magic(4) + 8 x 16B slave headers at +0x08 + Checksum(4)+Rsvd(4)), Entry = 24 B
 * SlvId: ARC = 3, VRM = 4, BCM = 5
 */
#include "CmdDbResolver.h"

static void BuildKey8(const char *Name, uint8_t Key[8]) {
    size_t i = 0U;
    NpPepZeroMem(Key, 8U);
    if (Name == NULL) {
        return;
    }
    while (i < 8U && Name[i] != '\0') {
        Key[i] = (uint8_t)Name[i];
        i++;
    }
}

int NpCmdDbInit(NP05J_CMD_DB_CTX *Ctx, const void *Base, uint32_t Size) {
    const uint8_t *p;
    uint32_t ver, magic;

    if (Ctx == NULL) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Ctx, sizeof(*Ctx));
    if (Base == NULL || Size < NP05J_CMD_DB_HDR_SIZE) {
        return NP_ERR_INVAL;
    }

    p = (const uint8_t *)Base;
    ver = NpPepReadLe32(p + 0x00U);
    magic = NpPepReadLe32(p + 0x04U);
    if (ver != 1U || magic != NP05J_CMD_DB_MAGIC) {
        return NP_ERR_INVAL;
    }

    Ctx->Base = p;
    Ctx->Size = Size;
    Ctx->Version = ver;
    Ctx->Magic = magic;
    Ctx->Valid = true;
    return NP_OK;
}

int NpCmdDbLookup(
    const NP05J_CMD_DB_CTX *Ctx,
    uint8_t                 SlvId,
    const char             *Name,
    NP05J_CMD_DB_ENTRY     *OutEntry) {
    uint8_t key[8];

    if (Ctx == NULL || !Ctx->Valid || Ctx->Base == NULL || Name == NULL || OutEntry == NULL) {
        return NP_ERR_INVAL;
    }
    if (SlvId == 0U || SlvId > 7U) {
        return NP_ERR_INVAL;
    }

    NpPepZeroMem(OutEntry, sizeof(*OutEntry));
    BuildKey8(Name, key);

    for (uint32_t s = 0U; s < NP05J_CMD_DB_MAX_SLV_ID; s++) {
        const uint8_t *sh = Ctx->Base + 0x08U + (s * 16U);
        uint16_t hdr_slv = NpPepReadLe16(sh + 0x00U);
        uint16_t hdr_off = NpPepReadLe16(sh + 0x02U);
        uint16_t data_off = NpPepReadLe16(sh + 0x04U);
        uint16_t cnt = NpPepReadLe16(sh + 0x06U);
        uint32_t table_off;
        uint32_t data_base;

        if (hdr_slv != (uint16_t)SlvId || cnt == 0U) {
            continue;
        }
        table_off = NP05J_CMD_DB_HDR_SIZE + (uint32_t)hdr_off;
        data_base = NP05J_CMD_DB_HDR_SIZE + (uint32_t)data_off;
        if (table_off >= Ctx->Size ||
            (uint32_t)cnt > (Ctx->Size - table_off) / NP05J_CMD_DB_ENTRY_SIZE) {
            continue;
        }

        for (uint32_t j = 0U; j < (uint32_t)cnt; j++) {
            const uint8_t *ent = Ctx->Base + table_off + (j * NP05J_CMD_DB_ENTRY_SIZE);
            bool match = true;
            for (uint32_t k = 0U; k < 8U; k++) {
                if (ent[k] != key[k]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                uint32_t addr = NpPepReadLe32(ent + 0x10U);
                uint16_t aux_len = NpPepReadLe16(ent + 0x14U);
                uint16_t aux_rel = NpPepReadLe16(ent + 0x16U);
                uint32_t aux_off = data_base + (uint32_t)aux_rel;

                if (addr == 0U) {
                    continue;
                }

                for (uint32_t k = 0U; k < 8U; k++) {
                    OutEntry->Name[k] = (char)ent[k];
                }
                OutEntry->Name[8] = '\0';
                OutEntry->SlvId = SlvId;
                OutEntry->AuxLen = aux_len;
                OutEntry->Addr = addr;
                OutEntry->Priority0 = NpPepReadLe32(ent + 0x08U);
                OutEntry->Priority1 = NpPepReadLe32(ent + 0x0CU);

                if (SlvId == CMD_DB_SLV_ID_BCM &&
                    aux_len >= NP05J_BCM_DB_AUX_MIN &&
                    aux_off <= Ctx->Size &&
                    (Ctx->Size - aux_off) >= NP05J_BCM_DB_AUX_MIN) {
                    const uint8_t *aux = Ctx->Base + aux_off;
                    OutEntry->BcmAux.BwUnit = NpPepReadLe32(aux + 0x00U);
                    OutEntry->BcmAux.BcmPort = NpPepReadLe16(aux + 0x04U);
                    OutEntry->BcmAux.ClkId = aux[6];
                    OutEntry->HasBcmAux = true;
                } else if (SlvId == CMD_DB_SLV_ID_ARC &&
                           aux_len >= 2U &&
                           aux_off <= Ctx->Size &&
                           (Ctx->Size - aux_off) >= (uint32_t)aux_len) {
                    const uint8_t *aux = Ctx->Base + aux_off;
                    uint32_t n = (uint32_t)aux_len / 2U;
                    if (n > 16U) {
                        n = 16U;
                    }
                    for (uint32_t k = 0U; k < n; k++) {
                        OutEntry->ArcLevels[k] = NpPepReadLe16(aux + (k * 2U));
                    }
                    OutEntry->ArcLevelCount = (uint8_t)n;
                    OutEntry->HasArcAux = true;
                }
                return NP_OK;
            }
        }
    }

    return NP_ERR_NOENT;
}

uint32_t NpCmdDbLookupAddr(
    const NP05J_CMD_DB_CTX *Ctx,
    uint8_t                 SlvId,
    const char             *Name) {
    NP05J_CMD_DB_ENTRY ent;
    if (NpCmdDbLookup(Ctx, SlvId, Name, &ent) == NP_OK) {
        return ent.Addr;
    }
    return 0U;
}

uint32_t NpCmdDbCountEntries(const NP05J_CMD_DB_CTX *Ctx, uint8_t SlvId) {
    uint32_t total = 0U;
    if (Ctx == NULL || !Ctx->Valid || Ctx->Base == NULL) {
        return 0U;
    }
    for (uint32_t s = 0U; s < NP05J_CMD_DB_MAX_SLV_ID; s++) {
        const uint8_t *sh = Ctx->Base + 0x08U + (s * 16U);
        uint16_t hdr_slv = NpPepReadLe16(sh + 0x00U);
        uint16_t cnt = NpPepReadLe16(sh + 0x06U);
        if (hdr_slv == (uint16_t)SlvId) {
            total += (uint32_t)cnt;
        }
    }
    return total;
}

int NpCmdDbResolveArcCorner(
    const NP05J_CMD_DB_CTX *Ctx,
    const char             *Name,
    uint16_t                MinVlvl,
    uint32_t               *OutAddr,
    uint32_t               *OutArcIdx,
    uint16_t               *OutVlvl) {
    NP05J_CMD_DB_ENTRY ent;
    int rc;

    if (Ctx == NULL || Name == NULL || OutAddr == NULL || OutArcIdx == NULL) {
        return NP_ERR_INVAL;
    }
    rc = NpCmdDbLookup(Ctx, CMD_DB_SLV_ID_ARC, Name, &ent);
    if (rc != NP_OK || ent.Addr == 0U || !ent.HasArcAux || ent.ArcLevelCount == 0U) {
        return NP_ERR_NOENT;
    }
    *OutAddr = ent.Addr;
    if (MinVlvl == 0U) {
        *OutArcIdx = 0U;
        if (OutVlvl != NULL) {
            *OutVlvl = ent.ArcLevels[0];
        }
        return NP_OK;
    }
    for (uint32_t i = 0U; i < (uint32_t)ent.ArcLevelCount; i++) {
        uint16_t vl = ent.ArcLevels[i];
        if (vl == 0U && i > 0U) {
            break; /* ARC table end */
        }
        if (vl >= MinVlvl) {
            *OutArcIdx = i;
            if (OutVlvl != NULL) {
                *OutVlvl = vl;
            }
            return NP_OK;
        }
    }
    return NP_ERR_NOENT;
}
