/*
 * AcpiPowerResourceBridge.c — Map NP05J ACPI Power Resource Identifiers to Real Rails
 */
#include "AcpiPowerResourceBridge.h"

static char AsciiUpper(char c) {
    if (c >= 'a' && c <= 'z') {
        return (char)(c - 'a' + 'A');
    }
    return c;
}

static bool ContainsNoCase(const char *Haystack, const char *Needle) {
    if (Haystack == NULL || Needle == NULL || Needle[0] == '\0') {
        return false;
    }
    for (size_t i = 0U; i < 64U && Haystack[i] != '\0'; i++) {
        size_t j = 0U;
        while (Needle[j] != '\0') {
            char c1 = Haystack[i + j];
            char c2 = Needle[j];
            if (c1 == '\0') {
                return false;
            }
            if (AsciiUpper(c1) != AsciiUpper(c2)) {
                break;
            }
            j++;
        }
        if (Needle[j] == '\0') {
            return true;
        }
    }
    return false;
}

int NpAcpiPrInit(NP05J_ACPI_PR_BRIDGE *Bridge, NP05J_RAIL_ARBITER *Arb) {
    if (Bridge == NULL || Arb == NULL || !Arb->Initialized) {
        return NP_ERR_INVAL;
    }
    NpPepZeroMem(Bridge, sizeof(*Bridge));
    Bridge->Arb = Arb;
    return NP_OK;
}

int NpAcpiPrSetResourceState(
    NP05J_ACPI_PR_BRIDGE *Bridge,
    const char           *ResourceName,
    uint32_t              ClientTag,
    bool                  PowerOn) {
    NP05J_RAIL_ID rail_id;
    int st;

    if (Bridge == NULL || Bridge->Arb == NULL || !Bridge->Arb->Initialized ||
        ResourceName == NULL || ClientTag == 0U) {
        return NP_ERR_INVAL;
    }

    if (ContainsNoCase(ResourceName, "LDOM7") || ContainsNoCase(ResourceName, "PFAN") || ContainsNoCase(ResourceName, "FAN")) {
        rail_id = NP05J_RAIL_LDOM7_FAN;
    } else if (ContainsNoCase(ResourceName, "LDOB14") || ContainsNoCase(ResourceName, "TCHA")) {
        rail_id = NP05J_RAIL_LDOB14_TOUCH_AVDD;
    } else if (ContainsNoCase(ResourceName, "LDOB4") || ContainsNoCase(ResourceName, "PTCH") || ContainsNoCase(ResourceName, "SYNA")) {
        rail_id = NP05J_RAIL_LDOB4_TOUCH_VIO;
    } else if (ContainsNoCase(ResourceName, "LDOB15") || ContainsNoCase(ResourceName, "WCD")) {
        rail_id = NP05J_RAIL_LDOB15_USBC_WCD;
    } else if (ContainsNoCase(ResourceName, "LDOB5") || ContainsNoCase(ResourceName, "PUSB") || ContainsNoCase(ResourceName, "USBC")) {
        rail_id = NP05J_RAIL_LDOB5_USBC_PHY;
    } else if (ContainsNoCase(ResourceName, "LDOM3") || ContainsNoCase(ResourceName, "I2C8") || ContainsNoCase(ResourceName, "TAG0") || ContainsNoCase(ResourceName, "BOS0")) {
        rail_id = NP05J_RAIL_LDOM3_I2C8;
    } else if (ContainsNoCase(ResourceName, "LDOB1") || ContainsNoCase(ResourceName, "HALL")) {
        rail_id = NP05J_RAIL_LDOB1_HALL;
    } else if (ContainsNoCase(ResourceName, "GPU_CX") || ContainsNoCase(ResourceName, "PGPU") || ContainsNoCase(ResourceName, "GPU0")) {
        /* GPU_CC_CX_GDSCR (0x03D99080) is owned exclusively by GPU PEP Slumber Mode 2 under gGpuPowerLock.
         * Never write CX GDSC or force parent cx.lvl/mx.lvl ON from the DPM bridge on GPU0 D0/D3. */
        return NP_OK;
    } else if (ContainsNoCase(ResourceName, "GFX")) {
        rail_id = NP05J_RAIL_GFX_LVL;
    } else if (NpRailFindByName(ResourceName, &rail_id) != NP_OK) {
        Bridge->UnmappedCalls++;
        return NP_ERR_NOENT;
    }

    st = NpRailVoteClient(Bridge->Arb, rail_id, ClientTag, PowerOn, 0U, 0U);
    if (st == NP_OK) {
        if (PowerOn) {
            Bridge->OnTransitions++;
        } else {
            Bridge->OffTransitions++;
        }
    }
    return st;
}
