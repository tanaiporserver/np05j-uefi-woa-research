/** @file
  Np05jPmicGlinkMsg.h — WP PMIC GLink Protocol (Rev 0x1000B) & ADSP Wire Messages.

  Matches BOOT.MXF.2.5.1 QcomPkg/Include/Protocol/EFIPmicGlink.h and
  Drivers/PmicGlinkDxe/wp/pmic_glink_msg.h.

  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef __NP05J_PMIC_GLINK_MSG_H__
#define __NP05J_PMIC_GLINK_MSG_H__

#include <Uefi.h>

#define EFI_PMICGLINK_PROTOCOL_REVISION_B  0x000000000001000BULL

#define PMIC_GLINK_PKT_SIZE                0x1000U
#define PMIC_GLINK_RX_FIFO_DEPTH           6U
#define PMIC_GLINK_XPORT_NAME              "SMEM"
#define PMIC_GLINK_REMOTE_SS_NAME          "lpass"
#define PMIC_GLINK_COMM_ADSP_PORT_NAME     "PMIC_RTR_ADSP_APPS"

#define PMIC_GLINK_POWER_ON_LINE           0x00000001U
#define PMIC_GLINK_DISCHARGING             0x00000002U
#define PMIC_GLINK_CHARGING                0x00000004U
#define PMIC_GLINK_BATTERY_CRITICAL1       0x00000008U

#define UCSI_BUFFER_SIZE                   48U
#define USBC_WRITE_BUFFER_SIZE             8U
#define USBC_READ_BUFFER_SIZE              132U
#define USBC_NOTIFY_PAYLOAD_SIZE           16U
#define QCMB_BUFFER_SIZE                   48U
#define MAX_OEM_PROPERTY_DATA_SIZE         16U
#define BATT_MNGR_MAX_STRING_LEN           128U
#define BATT_MNGR_BATT_CHEMISTRY_MAX_LEN   4U

#define PMIC_GLINK_MSG_OWNER_CHARGER       32778U
#define PMIC_GLINK_MSG_OWNER_USB_TYPE_C    32779U
#define PMIC_GLINK_MSG_OWNER_USBC_PAN      32780U
#define PMIC_GLINK_MSG_OWNER_QBG_DEBUG     32781U
#define PMIC_GLINK_MSG_OWNER_OEM           32782U
#define PMIC_GLINK_MSG_OWNER_MISC          32784U

#define PMIC_GLINK_MSG_TYPE_REQ_RESP       1U
#define PMIC_GLINK_MSG_TYPE_NOTIFICATION   2U

#define BATT_MNGR_GET_BATT_ID_REQ                 0x0000U
#define BATT_MNGR_GET_CHARGER_STATUS_REQ          0x0001U
#define BATT_MNGR_NOTIFY_IND                      0x0007U
#define BATT_MNGR_GET_BATTERY_INFORMATION_REQ     0x0009U
#define BATT_MNGR_NOTIFY_SHUTDOWN                 0x0047U /* SM8750 ADSP BC_SHUTDOWN_NOTIFY (with MSG_TYPE_NOTIFICATION=2) */
#define BATT_MNGR_NOTIFY_SHUTDOWN_WP_LEGACY       0x0022U /* Legacy WP opcode reference */
#define BATT_MNGR_POWER_SUPPLY_GET_REQ            0x0030U
#define BATT_MNGR_GET_CHARGER_POWER_REQ           0x0047U /* Distinct MSG_TYPE_REQ_RESP=1 */

#define POWER_SUPPLY_OCV                          6U

#define UCSI_READ_BUFFER_REQ                      0x0011U
#define UCSI_WRITE_BUFFER_REQ                     0x0012U
#define UCSI_NOTIFY_IND                           0x0013U

#define USBC_CMD_READ_REQ                         0x0014U
#define USBC_CMD_WRITE_REQ                        0x0015U
#define USBC_NOTIFY_IND                           0x0016U

#define OEM_OPCODE_READ_BUFFER                    0x0101U
#define OEM_OPCODE_WRITE_BUFFER                   0x0102U
#define OEM_OPCODE_NOTIFY_IND                     0x0103U
#define OEM_OPCODE_SEND_RECEIVE_BUFFER            0x0104U

#define QCMB_READ_BUFFER_REQ                      0x0080U
#define QCMB_WRITE_BUFFER_REQ                     0x0081U
#define QCMB_NOTIFY_IND                           0x0082U

typedef enum _EFI_PMIC_GLINK_CHARGING_SOURCE {
  PMIC_GLINK_CHARGING_SOURCE_TYPE_AC       = 1,
  PMIC_GLINK_CHARGING_SOURCE_TYPE_USB      = 2,
  PMIC_GLINK_CHARGING_SOURCE_TYPE_WIRELESS = 3,
  PMIC_GLINK_CHARGING_SOURCE_TYPE_MAX      = 4
} EFI_PMIC_GLINK_CHARGING_SOURCE;

typedef struct _EFI_PM_GLINK_BATT_STATUS_INFO {
  UINT32                         StateOfCharge;
  INT32                          ChargeCurrent;
  INT32                          BatteryVoltage;
  INT32                          BatteryTemperature;
  UINT32                         PowerState;
  EFI_PMIC_GLINK_CHARGING_SOURCE ChargingSource;
  UINT32                         StateOfChargeCentiPct;
} EFI_PM_GLINK_BATT_STATUS_INFO;

typedef struct _EFI_PM_GLINK_CHARGER_POWER {
  EFI_PMIC_GLINK_CHARGING_SOURCE charging_source;
  UINT32                         voltage_mv;
  UINT32                         current_ma;
} EFI_PM_GLINK_CHARGER_POWER;

typedef struct _EFI_PM_GLINK_LINK_STATUS {
  BOOLEAN IsPMICChannelOpen;
} EFI_PM_GLINK_LINK_STATUS;

typedef struct {
  UINT32 msg_owner;
  UINT32 msg_type;
  UINT32 opcode;
} PMIC_GLINK_HEADER_TYPE;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 battery_id;
} batt_mngr_get_batt_id_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 battery_id;
} batt_mngr_get_charger_status_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 battery_state;
  UINT32                 capacity;
  INT32                  rate;
  UINT32                 battery_voltage;
  UINT32                 power_state;
  INT32                  charging_source;
  UINT32                 battery_temperature;
} batt_mngr_get_charger_status_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 notification;
} batt_mngr_notify_ind_msg;

#pragma pack(push, 1)
typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 notification;
} battman_shutdown_notify_msg;
#pragma pack(pop)

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 battery_id;
} batt_mngr_get_battery_information_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 power_unit;
  UINT32                 design_capacity;
  UINT32                 last_full_capacity;
  UINT32                 battery_tech;
  UINT32                 design_voltage;
  UINT32                 capacity_warning;
  UINT32                 capacity_low;
  UINT32                 cycle_count;
  UINT32                 accuracy;
  UINT32                 max_sample_time;
  UINT32                 min_sample_time;
  UINT32                 max_average_interval;
  UINT32                 min_average_interval;
  UINT32                 capacity_granularity1;
  UINT32                 capacity_granularity2;
  UINT32                 swappable;
  UINT32                 capabilities;
  CHAR8                  model_number[BATT_MNGR_MAX_STRING_LEN];
  CHAR8                  serial_number[BATT_MNGR_MAX_STRING_LEN];
  CHAR8                  battery_type[BATT_MNGR_MAX_STRING_LEN];
  CHAR8                  oem_info[BATT_MNGR_MAX_STRING_LEN];
  CHAR8                  battery_chemistry[BATT_MNGR_BATT_CHEMISTRY_MAX_LEN];
  CHAR8                  uid[BATT_MNGR_MAX_STRING_LEN];
  UINT32                 critical_bias;
  UINT8                  day;
  UINT8                  month;
  UINT16                 year;
  UINT32                 battery_id;
} batt_mngr_get_battery_information_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 battery_id;
  UINT32                 property_id;
  UINT32                 value;
} power_supply_property_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 property_id;
  UINT32                 value;
  UINT32                 return_code;
} power_supply_property_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
} battman_get_charger_power_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  INT32                  charging_source;
  UINT32                 voltage_mv;
  UINT32                 current_ma;
  UINT32                 return_code;
} battman_get_charger_power_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  read_buffer[UCSI_BUFFER_SIZE];
  UINT32                 return_code;
} ucsi_read_buffer_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  write_buffer[UCSI_BUFFER_SIZE];
  UINT32                 reserved;
} ucsi_write_buffer_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 return_code;
} ucsi_usbc_write_buffer_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 notification;
  UINT32                 receiver;
  UINT32                 reserved;
} ucsi_notify_ind_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  read_buffer[USBC_READ_BUFFER_SIZE];
  UINT32                 return_code;
} usbc_read_buffer_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  write_buffer[USBC_WRITE_BUFFER_SIZE];
  UINT32                 reserved;
} usbc_write_buffer_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 data_size;
  UINT32                 oem_buffer[MAX_OEM_PROPERTY_DATA_SIZE];
} battman_oem_send_receive_req_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
} qcmb_read_buffer_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  read_buffer[QCMB_BUFFER_SIZE];
  UINT32                 return_code;
} qcmb_read_buffer_resp_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT8                  write_buffer[QCMB_BUFFER_SIZE];
  UINT32                 reserved;
} qcmb_write_buffer_req_msg;

typedef struct {
  PMIC_GLINK_HEADER_TYPE header;
  UINT32                 return_code;
} qcmb_write_buffer_resp_msg;

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_UCSI_READ_BUFFER)(
  OUT UINT8 **ppReadBuffer,
  IN  UINT8   size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_UCSI_WRITE_BUFFER)(
  IN UINT8 *pWriteBuffer,
  IN UINT8  size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_USBC_READ_BUFFER)(
  IN OUT UINT8 **ppReadBuffer,
  IN     UINT8   size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_USBC_WRITE_BUFFER)(
  IN UINT8 *pWriteBuffer,
  IN UINT8  size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_GET_BATTERY_COUNT)(
  OUT UINT32 *BatteryCount
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_GET_BATTERY_STATUS)(
  IN  UINT32                         battery_index,
  OUT EFI_PM_GLINK_BATT_STATUS_INFO *pBattStsInfo
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_IS_BATTERY_PRESENT)(
  IN  UINT32   battery_index,
  OUT BOOLEAN *pBatteryPresent
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CONNECT)(
  VOID
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_DISCONNECT)(
  VOID
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_CONNECT)(
  VOID
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_DISCONNECT)(
  VOID
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_LINK_STATUS)(
  OUT EFI_PM_GLINK_LINK_STATUS *PmicGLinkStatus
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_LINK_STATUS)(
  OUT EFI_PM_GLINK_LINK_STATUS *PmicGLinkStatus
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_SET_PROPERTIES)(
  IN UINT64 categories,
  IN UINT32 level
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_GET_BUFFER)(
  IN  UINT32  max_logsize,
  OUT CHAR8  *ReceivedBuffer
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_GET_QBG_DUMP)(
  OUT UINT32 *ReceivedQbgDumpSize,
  OUT UINT32 *ReceivedQbgDump,
  IN  UINT32  battery_cell_id,
  IN  UINT8   QBGDumpSelection
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_GET_BATTERY_STATUS_EXT)(
  OUT UINT32 *battery_ocv
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_GET_CHARGER_POWER)(
  OUT EFI_PM_GLINK_CHARGER_POWER *pChargerPower
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_SEND_SHDN_NOTIFICATION)(
  VOID
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_CPDLOG_GET_INIT_BUFFER)(
  IN  UINT32  max_logsize,
  OUT CHAR8  *ReceivedBuffer
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_OEM_EXTENSION)(
  IN OUT UINT32 *pDataBuffer,
  IN     UINT8   size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_QCMB_READ)(
  OUT UINT8 *pData,
  OUT UINT8 *size
  );

typedef EFI_STATUS (EFIAPI *EFI_PMIC_GLINK_QCMB_WRITE)(
  IN UINT8 *pData,
  IN UINT8  size
  );

typedef struct _EFI_PMIC_GLINK_PROTOCOL {
  UINT64                                 Revision;
  EFI_PMIC_GLINK_UCSI_READ_BUFFER        UCSIReadBuffer;
  EFI_PMIC_GLINK_UCSI_WRITE_BUFFER       UCSIWriteBuffer;
  EFI_PMIC_GLINK_USBC_READ_BUFFER        USBCReadBuffer;
  EFI_PMIC_GLINK_USBC_WRITE_BUFFER       USBCWriteBuffer;
  EFI_PMIC_GLINK_GET_BATTERY_COUNT       GetBatteryCount;
  EFI_PMIC_GLINK_GET_BATTERY_STATUS      GetBatteryStatus;
  EFI_PMIC_GLINK_IS_BATTERY_PRESENT      IsBatteryPresent;
  EFI_PMIC_GLINK_CONNECT                 Connect;
  EFI_PMIC_GLINK_LINK_STATUS             LinkStatus;
  EFI_PMIC_GLINK_CPDLOG_CONNECT          CpdlogConnect;
  EFI_PMIC_GLINK_CPDLOG_LINK_STATUS      CpdlogLinkStatus;
  EFI_PMIC_GLINK_CPDLOG_SET_PROPERTIES   CpdlogSetProperties;
  EFI_PMIC_GLINK_CPDLOG_GET_BUFFER       CpdlogGetBuffer;
  EFI_PMIC_GLINK_CPDLOG_GET_QBG_DUMP     CpdlogGetQbgDump;
  EFI_PMIC_GLINK_GET_BATTERY_STATUS_EXT  GetBatteryStatusExt;
  EFI_PMIC_GLINK_DISCONNECT              Disconnect;
  EFI_PMIC_GLINK_CPDLOG_DISCONNECT       CpdlogDisconnect;
  EFI_PMIC_GLINK_GET_CHARGER_POWER       GetChargerPower;
  EFI_PMIC_GLINK_SEND_SHDN_NOTIFICATION  SendShdnNotification;
  EFI_PMIC_GLINK_CPDLOG_GET_INIT_BUFFER  CpdlogGetInitBuffer;
  EFI_PMIC_GLINK_OEM_EXTENSION           OemExtention;
  EFI_PMIC_GLINK_QCMB_READ               QCMbRead;
  EFI_PMIC_GLINK_QCMB_WRITE              QCMbWrite;
} EFI_PMIC_GLINK_PROTOCOL;

extern EFI_GUID gQcomPmicGlinkProtocolGuid;

#endif /* __NP05J_PMIC_GLINK_MSG_H__ */
