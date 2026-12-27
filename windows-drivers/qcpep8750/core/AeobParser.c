/*
 * AeobParser.c — AeobParser v2: Real Qualcomm 'AeoB' (0x426F6541 LE) Recursive TLV Parser
 *                + Legacy "AEOB" Flat Record & ASCII Constraint Table Parser
 *
 * Zero heap allocation, bounded recursion depth <= 8, strict bounds/overflow checks.
 */
#include "AeobParser.h"
#include "AeobSm8750SmmcBlob.h"

#define NP05J_AEOB_LEGACY_HDR 8U
#define NP05J_AEOB_LEGACY_REC 28U

typedef struct _AEOB_TLV_VIEW {
    uint16_t       Type;
    uint16_t       Len;
    uint32_t       PayloadOff;
    uint32_t       EndOff;
    const uint8_t *Payload;
} AEOB_TLV_VIEW;

static inline char AeobToUpperAscii(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - ('a' - 'A'));
    }
    return c;
}

static bool AeobStrEqI(const char *A, const char *B) {
    size_t i = 0U;
    if (A == NULL || B == NULL) {
        return A == B;
    }
    while (A[i] != '\0' && B[i] != '\0') {
        if (AeobToUpperAscii(A[i]) != AeobToUpperAscii(B[i])) {
            return false;
        }
        i++;
    }
    return A[i] == B[i];
}

static uint64_t AeobReadLe64(const uint8_t *P) {
    uint64_t lo = (uint64_t)NpPepReadLe32(P);
    uint64_t hi = (uint64_t)NpPepReadLe32(P + 4U);
    return lo | (hi << 32);
}

static int AeobReadTlv(
    const uint8_t *Buf,
    uint32_t       Off,
    uint32_t       Limit,
    AEOB_TLV_VIEW *Out)
{
    uint16_t type;
    uint16_t len;

    if (Buf == NULL || Out == NULL || Off > Limit || (Limit - Off) < 4U) {
        return NP_ERR_INVAL;
    }
    type = NpPepReadLe16(Buf + Off);
    len  = NpPepReadLe16(Buf + Off + 2U);
    if ((Limit - Off - 4U) < (uint32_t)len) {
        return NP_ERR_INVAL;
    }

    Out->Type       = type;
    Out->Len        = len;
    Out->PayloadOff = Off + 4U;
    Out->EndOff     = Off + 4U + (uint32_t)len;
    Out->Payload    = Buf + Out->PayloadOff;
    return NP_OK;
}

static int AeobReadIntNode(
    const uint8_t *Buf,
    uint32_t       Off,
    uint32_t       Limit,
    uint64_t      *OutVal,
    uint32_t      *OutNextOff)
{
    AEOB_TLV_VIEW tlv;
    int rc = AeobReadTlv(Buf, Off, Limit, &tlv);
    if (rc != NP_OK || tlv.Type != NP05J_AEOB_TLV_INT || tlv.Len != 8U) {
        return NP_ERR_INVAL;
    }
    if (OutVal != NULL) {
        *OutVal = AeobReadLe64(tlv.Payload);
    }
    if (OutNextOff != NULL) {
        *OutNextOff = tlv.EndOff;
    }
    return NP_OK;
}

static int AeobReadStrNode(
    const uint8_t *Buf,
    uint32_t       Off,
    uint32_t       Limit,
    char          *OutStr,
    size_t         OutCap,
    uint32_t      *OutNextOff)
{
    AEOB_TLV_VIEW tlv;
    int rc = AeobReadTlv(Buf, Off, Limit, &tlv);
    if (rc != NP_OK || tlv.Type != NP05J_AEOB_TLV_STR || tlv.Len < 1U) {
        return NP_ERR_INVAL;
    }
    /* Strict NUL-termination check and reject embedded NUL bytes */
    if (tlv.Payload[tlv.Len - 1U] != 0U) {
        return NP_ERR_INVAL;
    }
    for (uint32_t i = 0U; i + 1U < (uint32_t)tlv.Len; i++) {
        if (tlv.Payload[i] == 0U) {
            return NP_ERR_INVAL;
        }
    }
    if (OutStr != NULL && OutCap > 0U) {
        NpPepCopyStr(OutStr, OutCap, (const char *)tlv.Payload);
    }
    if (OutNextOff != NULL) {
        *OutNextOff = tlv.EndOff;
    }
    return NP_OK;
}

/* Recursively validates any TLV subtree (bounded recursion depth <= NP05J_AEOB_MAX_DEPTH) */
static int AeobValidateSubtree(
    const uint8_t *Buf,
    uint32_t       Off,
    uint32_t       Limit,
    uint32_t       Depth,
    uint32_t      *OutNextOff)
{
    AEOB_TLV_VIEW tlv;
    int rc;

    if (Depth > NP05J_AEOB_MAX_DEPTH) {
        return NP_ERR_INVAL;
    }
    rc = AeobReadTlv(Buf, Off, Limit, &tlv);
    if (rc != NP_OK) {
        return rc;
    }
    if (tlv.Type == NP05J_AEOB_TLV_INT) {
        if (tlv.Len != 8U) {
            return NP_ERR_INVAL;
        }
    } else if (tlv.Type == NP05J_AEOB_TLV_STR) {
        if (tlv.Len < 1U || tlv.Payload[tlv.Len - 1U] != 0U) {
            return NP_ERR_INVAL;
        }
        for (uint32_t i = 0U; i + 1U < (uint32_t)tlv.Len; i++) {
            if (tlv.Payload[i] == 0U) {
                return NP_ERR_INVAL;
            }
        }
    } else if (tlv.Type == NP05J_AEOB_TLV_PKG) {
        uint32_t cur = tlv.PayloadOff;
        if (Depth >= NP05J_AEOB_MAX_DEPTH) {
            return NP_ERR_INVAL;
        }
        while (cur < tlv.EndOff) {
            rc = AeobValidateSubtree(Buf, cur, tlv.EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        if (cur != tlv.EndOff) {
            return NP_ERR_INVAL;
        }
    } else {
        return NP_ERR_INVAL;
    }

    if (OutNextOff != NULL) {
        *OutNextOff = tlv.EndOff;
    }
    return NP_OK;
}

/* Parse resource action package: PKG[STR "CLOCK"|"FOOTSWITCH", PKG[STR name, INT action], ...] */
static int AeobParseResourcePkg(
    const uint8_t     *Buf,
    uint32_t           PayloadOff,
    uint32_t           EndOff,
    uint32_t           Depth,
    NP05J_AEOB_FSTATE *FState)
{
    char tag[24];
    uint32_t cur = PayloadOff;
    NP05J_AEOB_RES_KIND kind = NP05J_AEOB_RES_UNKNOWN;
    int rc;

    if (Depth > NP05J_AEOB_MAX_DEPTH) {
        return NP_ERR_INVAL;
    }
    rc = AeobReadStrNode(Buf, cur, EndOff, tag, sizeof(tag), &cur);
    if (rc != NP_OK) {
        return rc;
    }
    if (AeobStrEqI(tag, "CLOCK")) {
        kind = NP05J_AEOB_RES_CLOCK;
    } else if (AeobStrEqI(tag, "FOOTSWITCH")) {
        kind = NP05J_AEOB_RES_FOOTSWITCH;
    } else {
        /* Validate remaining children structurally even for unknown resource tags */
        while (cur < EndOff) {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
    }

    if (cur >= EndOff) {
        return NP_ERR_INVAL;
    }

    while (cur < EndOff) {
        AEOB_TLV_VIEW itemPkg;
        uint32_t icur;
        char resName[NP05J_AEOB_NAME_CAP];
        uint64_t actVal = 0ULL;

        if (Depth + 1U > NP05J_AEOB_MAX_DEPTH) {
            return NP_ERR_INVAL;
        }
        rc = AeobReadTlv(Buf, cur, EndOff, &itemPkg);
        if (rc != NP_OK || itemPkg.Type != NP05J_AEOB_TLV_PKG) {
            return NP_ERR_INVAL;
        }
        icur = itemPkg.PayloadOff;
        rc = AeobReadStrNode(Buf, icur, itemPkg.EndOff, resName, sizeof(resName), &icur);
        if (rc != NP_OK || resName[0] == '\0') {
            return NP_ERR_INVAL;
        }
        rc = AeobReadIntNode(Buf, icur, itemPkg.EndOff, &actVal, &icur);
        if (rc != NP_OK || actVal == 0ULL || actVal > 0xFFFFFFFFULL) {
            return NP_ERR_INVAL;
        }
        /* Validate any optional extra fields inside resource entry */
        while (icur < itemPkg.EndOff) {
            rc = AeobValidateSubtree(Buf, icur, itemPkg.EndOff, Depth + 2U, &icur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        if (icur != itemPkg.EndOff) {
            return NP_ERR_INVAL;
        }

        if (FState != NULL && FState->ActionCount < NP05J_AEOB_MAX_ACTIONS) {
            NP05J_AEOB_ACTION *dst = &FState->Actions[FState->ActionCount++];
            dst->Kind   = kind;
            dst->Action = (uint32_t)actVal;
            NpPepCopyStr(dst->Name, sizeof(dst->Name), resName);
        }
        cur = itemPkg.EndOff;
    }

    return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
}

/* Parse FSTATE package: PKG[STR "FSTATE", INT fstate_idx, PKG(res)...] */
static int AeobParseFStatePkg(
    const uint8_t        *Buf,
    uint32_t              PayloadOff,
    uint32_t              EndOff,
    uint32_t              Depth,
    NP05J_AEOB_COMPONENT *Comp)
{
    char tag[24];
    uint64_t fsIdx = 0ULL;
    uint32_t cur = PayloadOff;
    NP05J_AEOB_FSTATE *fstate = NULL;
    int rc;

    if (Depth > NP05J_AEOB_MAX_DEPTH) {
        return NP_ERR_INVAL;
    }
    rc = AeobReadStrNode(Buf, cur, EndOff, tag, sizeof(tag), &cur);
    if (rc != NP_OK) {
        return rc;
    }
    if (!AeobStrEqI(tag, "FSTATE")) {
        while (cur < EndOff) {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
    }

    rc = AeobReadIntNode(Buf, cur, EndOff, &fsIdx, &cur);
    if (rc != NP_OK || fsIdx > 0xFFFFFFFFULL) {
        return NP_ERR_INVAL;
    }

    if (Comp != NULL && Comp->FStateCount < NP05J_AEOB_MAX_FSTATES) {
        fstate = &Comp->FStates[Comp->FStateCount++];
        NpPepZeroMem(fstate, sizeof(*fstate));
        fstate->FStateIndex = (uint32_t)fsIdx;
    }

    while (cur < EndOff) {
        AEOB_TLV_VIEW child;
        rc = AeobReadTlv(Buf, cur, EndOff, &child);
        if (rc != NP_OK) {
            return rc;
        }
        if (child.Type == NP05J_AEOB_TLV_PKG) {
            rc = AeobParseResourcePkg(Buf, child.PayloadOff, child.EndOff, Depth + 1U, fstate);
            if (rc != NP_OK) {
                return rc;
            }
        } else {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
            continue;
        }
        cur = child.EndOff;
    }

    return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
}

/* Parse COMPONENT package: PKG[STR "COMPONENT", INT comp_idx, PKG(FSTATE)...] */
static int AeobParseComponentPkg(
    const uint8_t     *Buf,
    uint32_t           PayloadOff,
    uint32_t           EndOff,
    uint32_t           Depth,
    NP05J_AEOB_DEVICE *Dev)
{
    char tag[24];
    uint64_t compIdx = 0ULL;
    uint32_t cur = PayloadOff;
    NP05J_AEOB_COMPONENT *comp = NULL;
    int rc;

    if (Depth > NP05J_AEOB_MAX_DEPTH) {
        return NP_ERR_INVAL;
    }
    rc = AeobReadStrNode(Buf, cur, EndOff, tag, sizeof(tag), &cur);
    if (rc != NP_OK) {
        return rc;
    }
    if (!AeobStrEqI(tag, "COMPONENT")) {
        while (cur < EndOff) {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
    }

    rc = AeobReadIntNode(Buf, cur, EndOff, &compIdx, &cur);
    if (rc != NP_OK || compIdx > 0xFFFFFFFFULL) {
        return NP_ERR_INVAL;
    }

    if (Dev != NULL && Dev->ComponentCount < NP05J_AEOB_MAX_COMPONENTS) {
        comp = &Dev->Components[Dev->ComponentCount++];
        NpPepZeroMem(comp, sizeof(*comp));
        comp->ComponentIndex = (uint32_t)compIdx;
    }

    while (cur < EndOff) {
        AEOB_TLV_VIEW child;
        rc = AeobReadTlv(Buf, cur, EndOff, &child);
        if (rc != NP_OK) {
            return rc;
        }
        if (child.Type == NP05J_AEOB_TLV_PKG) {
            rc = AeobParseFStatePkg(Buf, child.PayloadOff, child.EndOff, Depth + 1U, comp);
            if (rc != NP_OK) {
                return rc;
            }
        } else {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
            continue;
        }
        cur = child.EndOff;
    }

    return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
}

/* Parse top-level DEVICE package: PKG[STR "DEVICE", STR acpi_path, PKG(COMPONENT)...] */
static int AeobParseDevicePkg(
    const uint8_t    *Buf,
    uint32_t          PayloadOff,
    uint32_t          EndOff,
    uint32_t          Depth,
    NP05J_AEOB_GRAPH *Graph,
    NP05J_AEOB_TABLE *SummaryTable)
{
    char tag[24];
    char devPath[NP05J_AEOB_DEV_PATH_CAP];
    uint32_t cur = PayloadOff;
    NP05J_AEOB_DEVICE *dev = NULL;
    int rc;

    if (Depth > NP05J_AEOB_MAX_DEPTH) {
        return NP_ERR_INVAL;
    }
    rc = AeobReadStrNode(Buf, cur, EndOff, tag, sizeof(tag), &cur);
    if (rc != NP_OK) {
        return rc;
    }
    if (!AeobStrEqI(tag, "DEVICE")) {
        while (cur < EndOff) {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
        }
        return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
    }

    rc = AeobReadStrNode(Buf, cur, EndOff, devPath, sizeof(devPath), &cur);
    if (rc != NP_OK || devPath[0] == '\0') {
        return NP_ERR_INVAL;
    }

    if (Graph != NULL && Graph->DeviceCount < NP05J_AEOB_MAX_DEVICES) {
        dev = &Graph->Devices[Graph->DeviceCount++];
        NpPepZeroMem(dev, sizeof(*dev));
        NpPepCopyStr(dev->DevicePath, sizeof(dev->DevicePath), devPath);
    }
    if (SummaryTable != NULL && SummaryTable->RuleCount < NP05J_MAX_AEOB_RULES) {
        NP05J_AEOB_RULE *r = &SummaryTable->Rules[SummaryTable->RuleCount++];
        NpPepZeroMem(r, sizeof(*r));
        NpPepCopyStr(r->SubsysName, sizeof(r->SubsysName), devPath);
        r->MinDStateForSs1 = 4U;
        r->Flags = 1U; /* v2 AeoB graph entry */
    }

    while (cur < EndOff) {
        AEOB_TLV_VIEW child;
        rc = AeobReadTlv(Buf, cur, EndOff, &child);
        if (rc != NP_OK) {
            return rc;
        }
        if (child.Type == NP05J_AEOB_TLV_PKG) {
            rc = AeobParseComponentPkg(Buf, child.PayloadOff, child.EndOff, Depth + 1U, dev);
            if (rc != NP_OK) {
                return rc;
            }
        } else {
            rc = AeobValidateSubtree(Buf, cur, EndOff, Depth + 1U, &cur);
            if (rc != NP_OK) {
                return rc;
            }
            continue;
        }
        cur = child.EndOff;
    }

    return (cur == EndOff) ? NP_OK : NP_ERR_INVAL;
}

static int AeobParseV2Internal(
    const uint8_t    *Buf,
    uint32_t          Len,
    NP05J_AEOB_GRAPH *Graph,
    NP05J_AEOB_TABLE *SummaryTable)
{
    uint32_t magic, totalSz, rootCnt;
    uint32_t cur, parsedRoots = 0U;

    if (Buf == NULL || Len < NP05J_AEOB_V2_HEADER_SIZE) {
        return NP_ERR_INVAL;
    }
    magic   = NpPepReadLe32(Buf);
    totalSz = NpPepReadLe32(Buf + 4U);
    rootCnt = NpPepReadLe32(Buf + 8U);

    if (magic != NP05J_AEOB_V2_MAGIC || totalSz != Len ||
        rootCnt == 0U || rootCnt > NP05J_AEOB_MAX_ROOTS) {
        return NP_ERR_INVAL;
    }

    cur = NP05J_AEOB_V2_HEADER_SIZE;
    while (cur < Len) {
        AEOB_TLV_VIEW rootTlv;
        int rc = AeobReadTlv(Buf, cur, Len, &rootTlv);
        if (rc != NP_OK || rootTlv.Type != NP05J_AEOB_TLV_PKG) {
            return NP_ERR_INVAL;
        }
        rc = AeobParseDevicePkg(Buf, rootTlv.PayloadOff, rootTlv.EndOff, 1U, Graph, SummaryTable);
        if (rc != NP_OK) {
            return rc;
        }
        cur = rootTlv.EndOff;
        parsedRoots++;
        if (parsedRoots > rootCnt) {
            return NP_ERR_INVAL;
        }
    }

    if (cur != Len || parsedRoots != rootCnt) {
        return NP_ERR_INVAL;
    }

    if (Graph != NULL) {
        Graph->TotalBytes = totalSz;
        Graph->RootCount  = rootCnt;
        Graph->Valid      = (Graph->DeviceCount > 0U);
        return Graph->Valid ? NP_OK : NP_ERR_INVAL;
    }
    if (SummaryTable != NULL) {
        SummaryTable->Valid = (SummaryTable->RuleCount > 0U);
        return SummaryTable->Valid ? NP_OK : NP_ERR_INVAL;
    }
    return NP_OK;
}

int NpAeobParseGraph(NP05J_AEOB_GRAPH *Graph, const void *Buf, uint32_t Len) {
    int rc;
    if (Graph == NULL) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Graph, sizeof(*Graph));
    if (Buf == NULL || Len < NP05J_AEOB_V2_HEADER_SIZE) {
        return NP_ERR_INVAL;
    }
    rc = AeobParseV2Internal((const uint8_t *)Buf, Len, Graph, NULL);
    if (rc != NP_OK) {
        NpPepZeroMem(Graph, sizeof(*Graph));
    }
    return rc;
}

static const char *AeobLeafSegment(const char *Path) {
    const char *leaf = Path;
    if (Path == NULL) {
        return NULL;
    }
    for (const char *p = Path; *p != '\0'; p++) {
        if (*p == '\\' || *p == '.') {
            leaf = p + 1;
        }
    }
    return leaf;
}

const NP05J_AEOB_DEVICE *NpAeobFindDevice(const NP05J_AEOB_GRAPH *Graph, const char *DevicePath) {
    const char *reqLeaf;

    if (Graph == NULL || !Graph->Valid || DevicePath == NULL || DevicePath[0] == '\0') {
        return NULL;
    }

    /* Pass 1: exact case-insensitive ACPI path match (e.g. "\_SB.MMU0", "\_SB.SMMU") */
    for (uint32_t i = 0U; i < Graph->DeviceCount; i++) {
        if (AeobStrEqI(Graph->Devices[i].DevicePath, DevicePath)) {
            return &Graph->Devices[i];
        }
    }

    /* Pass 2: leaf segment match (e.g. "ACPI\...\_SB.SMMU" or "SMMU" -> "\_SB.SMMU") */
    reqLeaf = AeobLeafSegment(DevicePath);
    if (reqLeaf != NULL && reqLeaf[0] != '\0') {
        for (uint32_t i = 0U; i < Graph->DeviceCount; i++) {
            const char *devLeaf = AeobLeafSegment(Graph->Devices[i].DevicePath);
            if (devLeaf != NULL && AeobStrEqI(devLeaf, reqLeaf)) {
                return &Graph->Devices[i];
            }
        }
    }

    return NULL;
}

const NP05J_AEOB_COMPONENT *NpAeobFindComponent(
    const NP05J_AEOB_DEVICE *Device,
    uint32_t                 ComponentIndex)
{
    if (Device == NULL) {
        return NULL;
    }
    for (uint32_t i = 0U; i < Device->ComponentCount; i++) {
        if (Device->Components[i].ComponentIndex == ComponentIndex) {
            return &Device->Components[i];
        }
    }
    return NULL;
}

const NP05J_AEOB_FSTATE *NpAeobFindFState(
    const NP05J_AEOB_GRAPH *Graph,
    const char             *DevicePath,
    uint32_t                ComponentIndex,
    uint32_t                FStateIndex)
{
    const NP05J_AEOB_DEVICE *dev = NpAeobFindDevice(Graph, DevicePath);
    const NP05J_AEOB_COMPONENT *comp = NpAeobFindComponent(dev, ComponentIndex);
    if (comp == NULL) {
        return NULL;
    }
    for (uint32_t i = 0U; i < comp->FStateCount; i++) {
        if (comp->FStates[i].FStateIndex == FStateIndex) {
            return &comp->FStates[i];
        }
    }
    return NULL;
}

void NpAeobGetDefaultSm8750Smmc(const uint8_t **OutBuf, uint32_t *OutLen) {
    if (OutBuf != NULL) {
        *OutBuf = gNp05jSm8750DefaultSmmcAeob;
    }
    if (OutLen != NULL) {
        *OutLen = NP05J_SM8750_SMMC_AEOB_SIZE;
    }
}

void NpAeobVclkInit(NP05J_AEOB_VCLK_TABLE *Tbl) {
    if (Tbl != NULL) {
        NpPepZeroMem(Tbl, sizeof(*Tbl));
    }
}

const NP05J_AEOB_VCLK_ENTRY *NpAeobVclkFind(const NP05J_AEOB_VCLK_TABLE *Tbl, const char *Name) {
    if (Tbl == NULL || Name == NULL || Name[0] == '\0') {
        return NULL;
    }
    for (uint32_t i = 0U; i < Tbl->Count && i < NP05J_AEOB_MAX_VCLK_SLOTS; i++) {
        if (AeobStrEqI(Tbl->Entries[i].Name, Name)) {
            return &Tbl->Entries[i];
        }
    }
    return NULL;
}

int NpAeobVclkVote(
    NP05J_AEOB_VCLK_TABLE *Tbl,
    NP05J_AEOB_RES_KIND    Kind,
    const char            *Name,
    uint32_t               Action,
    uint32_t              *OutNewRef)
{
    NP05J_AEOB_VCLK_ENTRY *entry = NULL;

    if (Tbl == NULL || Name == NULL || Name[0] == '\0' ||
        (Action != NP05J_AEOB_ACTION_VOTE_ON && Action != NP05J_AEOB_ACTION_VOTE_OFF)) {
        return NP_ERR_INVAL;
    }

    for (uint32_t i = 0U; i < Tbl->Count && i < NP05J_AEOB_MAX_VCLK_SLOTS; i++) {
        if (AeobStrEqI(Tbl->Entries[i].Name, Name)) {
            entry = &Tbl->Entries[i];
            break;
        }
    }
    if (entry == NULL) {
        if (Tbl->Count >= NP05J_AEOB_MAX_VCLK_SLOTS) {
            Tbl->OverflowDrops++;
            return NP_ERR_NOMEM;
        }
        entry = &Tbl->Entries[Tbl->Count++];
        NpPepZeroMem(entry, sizeof(*entry));
        entry->Kind = Kind;
        NpPepCopyStr(entry->Name, sizeof(entry->Name), Name);
    }

    if (Action == NP05J_AEOB_ACTION_VOTE_ON) {
        entry->RefCount++;
        entry->VoteOnCount++;
        Tbl->TotalOnVotes++;
    } else {
        if (entry->RefCount > 0U) {
            entry->RefCount--;
        }
        entry->VoteOffCount++;
        Tbl->TotalOffVotes++;
    }

    if (OutNewRef != NULL) {
        *OutNewRef = entry->RefCount;
    }
    return NP_OK;
}

/* =========================================================================
 * Legacy Flat "AEOB" / ASCII Constraint Table Parser (+ v2 'AeoB' detection)
 * ========================================================================= */

int NpAeobParseBuffer(NP05J_AEOB_TABLE *Table, const void *Buf, uint32_t Len) {
    const uint8_t *p;

    if (Table == NULL) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Table, sizeof(*Table));
    if (Buf == NULL || Len == 0U) {
        return NP_ERR_INVAL;
    }
    p = (const uint8_t *)Buf;

    /* 1. Real Qualcomm 'AeoB' (0x426F6541 LE) recursive TLV tree summary */
    if (Len >= NP05J_AEOB_V2_HEADER_SIZE && NpPepReadLe32(p) == NP05J_AEOB_V2_MAGIC) {
        int rc = AeobParseV2Internal(p, Len, NULL, Table);
        if (rc != NP_OK) {
            NpPepZeroMem(Table, sizeof(*Table));
        }
        return rc;
    }

    /* 2. Legacy flat binary "AEOB" (0x424F4541 LE) records */
    if (Len >= NP05J_AEOB_LEGACY_HDR && NpPepReadLe32(p) == NP05J_AEOB_LEGACY_MAGIC) {
        uint32_t cnt = NpPepReadLe32(p + 4U);
        if (cnt > NP05J_MAX_AEOB_RULES) {
            cnt = NP05J_MAX_AEOB_RULES;
        }
        for (uint32_t i = 0U; i < cnt; i++) {
            uint32_t off = NP05J_AEOB_LEGACY_HDR + (i * NP05J_AEOB_LEGACY_REC);
            if (off + NP05J_AEOB_LEGACY_REC > Len) {
                break;
            }
            NpPepCopyMem(Table->Rules[i].SubsysName, p + off, 15U);
            Table->Rules[i].SubsysName[15] = '\0';
            Table->Rules[i].MinDStateForSs1 = NpPepReadLe32(p + off + 16U);
            Table->Rules[i].RailFloorMv = NpPepReadLe32(p + off + 20U);
            Table->Rules[i].Flags = NpPepReadLe32(p + off + 24U);
            Table->RuleCount++;
        }
        Table->Valid = (Table->RuleCount > 0U);
        return Table->Valid ? NP_OK : NP_ERR_INVAL;
    }

    /* 3. ASCII fallback: "GPU0=4,0;UFS0=4,0;" */
    {
        uint32_t pos = 0U;
        while (pos < Len && Table->RuleCount < NP05J_MAX_AEOB_RULES) {
            NP05J_AEOB_RULE r;
            uint32_t npos = 0U;
            uint32_t val1 = 0U, val2 = 0U;
            bool saw_eq = false;

            NpPepZeroMem(&r, sizeof(r));
            while (pos < Len && (p[pos] == ' ' || p[pos] == ';' || p[pos] == '\r' || p[pos] == '\n')) {
                pos++;
            }
            if (pos >= Len) {
                break;
            }
            while (pos < Len && p[pos] != '=' && p[pos] != ';' && p[pos] != '\n') {
                if (npos + 1U < sizeof(r.SubsysName)) {
                    r.SubsysName[npos++] = (char)p[pos];
                }
                pos++;
            }
            if (pos < Len && p[pos] == '=') {
                saw_eq = true;
                pos++;
            }
            while (pos < Len && p[pos] >= '0' && p[pos] <= '9') {
                val1 = (val1 * 10U) + (uint32_t)(p[pos] - '0');
                pos++;
            }
            if (pos < Len && p[pos] == ',') {
                pos++;
                while (pos < Len && p[pos] >= '0' && p[pos] <= '9') {
                    val2 = (val2 * 10U) + (uint32_t)(p[pos] - '0');
                    pos++;
                }
            }
            while (pos < Len && p[pos] != ';' && p[pos] != '\n') {
                pos++;
            }
            if (saw_eq && npos > 0U) {
                r.MinDStateForSs1 = val1;
                r.RailFloorMv = val2;
                Table->Rules[Table->RuleCount++] = r;
            }
        }
        Table->Valid = (Table->RuleCount > 0U);
        return Table->Valid ? NP_OK : NP_ERR_INVAL;
    }
}

int NpAeobFindRule(const NP05J_AEOB_TABLE *Table, const char *SubsysName, NP05J_AEOB_RULE *OutRule) {
    if (Table == NULL || !Table->Valid || SubsysName == NULL || OutRule == NULL) {
        return NP_ERR_INVAL;
    }
    for (uint32_t i = 0U; i < Table->RuleCount; i++) {
        if (NpPepStrEqual(Table->Rules[i].SubsysName, SubsysName)) {
            *OutRule = Table->Rules[i];
            return NP_OK;
        }
    }
    return NP_ERR_NOENT;
}
