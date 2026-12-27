/*
 * TsensVadcHub.c — SM8750 TSENSv2 + VADC Fusion & Real VRM (SlvId = 4) Lookup
 */
#include "TsensVadcHub.h"

#define NP_TEMP_MIN_DECIC  (-400)
#define NP_TEMP_MAX_DECIC   1250
#define NP_GLITCH_STEP_DC   650
#define NP_GLITCH_SLEW_DC   250

static int32_t FilterSensor(
    int32_t   RawDc,
    int32_t  *LastValidDc,
    uint8_t  *PendingGlitch,
    bool      HasPrev,
    uint32_t *Outliers) {
    if (RawDc < NP_TEMP_MIN_DECIC || RawDc > NP_TEMP_MAX_DECIC) {
        *PendingGlitch = 0U;
        (*Outliers)++;
        if (!HasPrev) {
            *LastValidDc = 350;
            return 350;
        }
        return *LastValidDc;
    }
    if (HasPrev) {
        int32_t delta = RawDc - *LastValidDc;
        int32_t diff = (delta < 0) ? -delta : delta;
        if (diff > NP_GLITCH_STEP_DC) {
            if (*PendingGlitch == 0U) {
                /* 2-sample glitch verification: hold on 1st extreme jump, accept on 2nd
                 * consecutive high reading so real Oryon Prime bursts never stay blinded. */
                *PendingGlitch = 1U;
                return *LastValidDc;
            }
            *PendingGlitch = 0U;
            *LastValidDc = RawDc;
            return RawDc;
        }
        if (*PendingGlitch != 0U) {
            /* Previous sample snapped back to normal range -> confirmed single-sample glitch */
            *PendingGlitch = 0U;
            (*Outliers)++;
        }
    }
    *LastValidDc = RawDc;
    return RawDc;
}

void NpTsensHubInit(NP05J_TSENS_HUB *Hub) {
    if (Hub == NULL) {
        return;
    }
    NpThermZero(Hub, sizeof(*Hub));
    Hub->Initialized = true;
}

uint32_t NpTsensResolveVrmCmdDb(
    NP05J_TSENS_HUB *Hub,
    const void      *CmdDbBase,
    uint32_t         CmdDbSize,
    const char      *VrmName) {
    const uint8_t *base = (const uint8_t *)CmdDbBase;
    uint8_t key[8];

    if (CmdDbBase == NULL || CmdDbSize < NP_CMD_DB_HDR_SIZE || VrmName == NULL) {
        return 0U;
    }
    if (NpThermReadLe32(base + 0x00U) != 1U || NpThermReadLe32(base + 0x04U) != NP_CMD_DB_MAGIC) {
        return 0U;
    }

    NpThermZero(key, sizeof(key));
    for (size_t i = 0U; i < 8U && VrmName[i] != '\0'; i++) {
        key[i] = (uint8_t)VrmName[i];
    }

    /* CRITICAL FIX: SM8750 VRM slave ID = 4 (3 is ARC!); header[8] starts at +0x08 (Version+Magic=8B) */
    for (uint32_t s = 0U; s < 8U; s++) {
        const uint8_t *sh = base + 0x08U + (s * 16U);
        uint16_t slv_id = NpThermReadLe16(sh + 0x00U);
        uint16_t hdr_off = NpThermReadLe16(sh + 0x02U);
        uint16_t cnt = NpThermReadLe16(sh + 0x06U);
        uint32_t tbl_off;

        if (slv_id != (uint16_t)NP_CMD_DB_SLV_VRM || cnt == 0U) {
            continue;
        }
        tbl_off = NP_CMD_DB_HDR_SIZE + (uint32_t)hdr_off;
        if (tbl_off >= CmdDbSize || (uint32_t)cnt > (CmdDbSize - tbl_off) / NP_CMD_DB_ENTRY_SIZE) {
            continue;
        }
        for (uint32_t j = 0U; j < (uint32_t)cnt; j++) {
            const uint8_t *ent = base + tbl_off + (j * NP_CMD_DB_ENTRY_SIZE);
            bool match = true;
            for (uint32_t k = 0U; k < 8U; k++) {
                if (ent[k] != key[k]) {
                    match = false;
                    break;
                }
            }
            if (match) {
                uint32_t addr = NpThermReadLe32(ent + 0x10U);
                if (addr != 0U) {
                    if (Hub != NULL) {
                        Hub->Ldom7CmdDbAddr = addr;
                        Hub->Current.Ldom7CmdDbAddr = addr;
                    }
                    return addr;
                }
            }
        }
    }
    return 0U;
}

int NpTsensHubUpdate(
    NP05J_TSENS_HUB *Hub,
    int32_t          RawPerfDeciC,
    int32_t          RawPrimeDeciC,
    int32_t          RawGpuDeciC,
    int32_t          RawSysDeciC,
    int32_t          RawSkinDeciC,
    int32_t          RawBattDeciC) {
    int32_t perf, prime, gpu, sys, skin, batt;
    int32_t max_die, fused;
    uint32_t outliers = 0U;

    if (Hub == NULL || !Hub->Initialized) {
        return NP_THERM_ERR_INVAL;
    }

    perf  = FilterSensor(RawPerfDeciC,  &Hub->LastValidPerf,  &Hub->PendingGlitch[0], Hub->HasPrev, &outliers);
    prime = FilterSensor(RawPrimeDeciC, &Hub->LastValidPrime, &Hub->PendingGlitch[1], Hub->HasPrev, &outliers);
    gpu   = FilterSensor(RawGpuDeciC,   &Hub->LastValidGpu,   &Hub->PendingGlitch[2], Hub->HasPrev, &outliers);
    sys   = FilterSensor(RawSysDeciC,   &Hub->LastValidSys,   &Hub->PendingGlitch[3], Hub->HasPrev, &outliers);
    skin  = FilterSensor(RawSkinDeciC,  &Hub->LastValidSkin,  &Hub->PendingGlitch[4], Hub->HasPrev, &outliers);
    batt  = FilterSensor(RawBattDeciC,  &Hub->LastValidBatt,  &Hub->PendingGlitch[5], Hub->HasPrev, &outliers);

    max_die = perf;
    if (prime > max_die) max_die = prime;
    if (gpu > max_die) max_die = gpu;
    if (sys > max_die) max_die = sys;

    /* Weighted integer fusion: 50% MaxDie + 25% Sys + 25% Skin */
    fused = (max_die * 2 + sys + skin) / 4;

    Hub->Current.PerfCpuDeciC = perf;
    Hub->Current.PrimeCpuDeciC = prime;
    Hub->Current.GpuDeciC = gpu;
    Hub->Current.SysDeciC = sys;
    Hub->Current.SkinDeciC = skin;
    Hub->Current.BattDeciC = batt;
    Hub->Current.MaxDieDeciC = max_die;
    Hub->Current.FusedDeciC = fused;
    Hub->Current.SlopeDeciC = Hub->HasPrev ? (fused - Hub->PrevFusedDeciC) : 0;
    Hub->Current.OutliersRejected += outliers;
    Hub->Current.Ldom7CmdDbAddr = Hub->Ldom7CmdDbAddr;

    Hub->PrevFusedDeciC = fused;
    Hub->HasPrev = true;
    Hub->SampleCount++;
    return NP_THERM_OK;
}
