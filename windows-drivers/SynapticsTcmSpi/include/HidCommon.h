/*++
    Copyright (c) Microsoft Corporation. All Rights Reserved.
    Copyright (c) Bingxing Wang. All Rights Reserved.
    Copyright (c) LumiaWoA authors. All Rights Reserved.
    Adapted for nubia REDMAGIC Astra (NP05J, SM8750) Synaptics TCM v2.

    Module Name:
        HidCommon.h
--*/

#pragma once

#define PTP_MAX_CONTACT_POINTS      10U
#define TCM_MAX_FINGERS             10U
#define MAX_TOUCHES                 10U

#define PTP_COLLECTION_MOUSE        0U
#define PTP_COLLECTION_WINDOWS      3U

#define MODE_MULTI_TOUCH            0x02U
#define FINGER_STATUS               0x01U

/* HID Report IDs */
#define REPORTID_FINGER             0x01U
#define REPORTID_DEVICE_CAPS        0x02U
#define REPORTID_THQA               0x03U
#define REPORTID_REPORTMODE         0x04U

/* HID Descriptor Item Tokens */
#define USAGE_PAGE                  0x05U
#define USAGE_PAGE_1                0x06U
#define USAGE                       0x09U
#define USAGE_2                     0x0AU
#define USAGE_MINIMUM               0x19U
#define USAGE_MAXIMUM               0x29U
#define LOGICAL_MINIMUM             0x15U
#define LOGICAL_MINIMUM_2           0x16U
#define LOGICAL_MAXIMUM             0x25U
#define LOGICAL_MAXIMUM_2           0x26U
#define LOGICAL_MAXIMUM_3           0x27U
#define PHYSICAL_MINIMUM            0x35U
#define PHYSICAL_MINIMUM_2          0x36U
#define PHYSICAL_MAXIMUM            0x45U
#define PHYSICAL_MAXIMUM_2          0x46U
#define PHYSICAL_MAXIMUM_3          0x47U
#define UNIT_EXPONENT               0x55U
#define UNIT                        0x65U
#define UNIT_2                      0x66U

#define REPORT_ID                   0x85U
#define REPORT_COUNT                0x95U
#define REPORT_COUNT_2              0x96U
#define REPORT_SIZE                 0x75U
#define INPUT                       0x81U
#define FEATURE                     0xB1U

#define BEGIN_COLLECTION            0xA1U
#define END_COLLECTION              0xC0U

/* Dynamic patching sentinel masks (WOA-Project/SynapticsTouch pattern) */
#define X_MASK                      0xFEU, 0xFEU
#define Y_MASK                      0xFDU, 0xFDU

#define TOUCH_POOL_TAG              ((ULONG)'2mcT')
