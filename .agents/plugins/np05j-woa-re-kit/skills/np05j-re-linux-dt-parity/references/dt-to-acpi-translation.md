# NP05J SM8750P Device Tree -> ACPI & WDF Translation Reference

## Verified Silicon Parity Checkpoints

| Hardware Block | DTS Node (`vendor_boot_5.dts` / `NFDT_LIVE`) | MMIO Base | GIC SPI -> GSIV (INTID) | `_CCA` | DSDT Device & Children |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **IPCC** | `ipcc_mproc: qcom,ipcc@406000` | `0x00406000` | `0xE5` (229) -> **`261`** (`0x105`) | — | `IPCC` (`QCOM1046`) |
| **UFS HC** | `ufshc_mem: ufshc@1d84000` (`dma-coherent`) | `0x01D84000` | `0x109` (265) -> **`297`** (`0x129`) | **`1`** | `UFS0` (`QCOM24A5`) |
| **USB3** | `ssusb@a600000` (`dma-coherent`) | `0x0A600000` | `0x85` (133) -> **`165`** (`0x0A5`) | **`1`** | `URS0` / `USB0` |
| **MDP Display** | `mdss@ae00000` | `0x0AE00000` | `0x53` (83) -> **`115`** (`0x073`) | — | `GPU0` (`QCOM0F36`) |
| **QUP2 SE6 UART** | `qupv3_se14_4uart: qcom,qup_uart@898000` | `0x00898000` | `0x1CD` (461) -> **`493`** (`0x1ED`) | `0` | Bluetooth / HS-UART |
| **I2C Hub SE3** | `qupv3_hub_i2c3: i2c@98c000` | `0x0098C000` | `0x1D3` (467) -> **`499`** (`0x1F3`) | **`0`** | `I2C3` -> `TFA0` (`tfa98xx@34,@35`), `RGB0` (`aw22xxx_led@6a`) |
| **I2C Hub SE4** | `qupv3_hub_i2c4: i2c@990000` | `0x00990000` | `0x1D4` (468) -> **`500`** (`0x1F4`) | **`0`** | `I2C4` -> `HAP0` (`haptic_hv_l@5A`, `haptic_hv_r@5B`) |
| **I2C Hub SE8** | `qupv3_hub_i2c8: i2c@9a0000` | `0x009A0000` | `0x1D8` (472) -> **`504`** (`0x1F8`) | **`0`** | `I2C8` -> `BOS0` (`bos1921@44`), `TAG0` (`fmtag@57`) |
| **SPI4 Touch** | `qupv3_se4_spi: spi@a90000` + `GPIO 162` | `0x00A90000` | SPI `357` -> `389`; `GPIO 162` -> **`652`** (`0x28C`) | `0` | `TP00` (`SYNA8874`) |
| **SMMU GFX** | `kgsl_smmu@3da0000` (`virt_enabled=0`) | `0x03DA0000` | `NSgCfgIrpt = 706` (`0x2C2`) | **`1`** | `IORT Node[0]` ONLY (exclude `apps_smmu 0x15000000`) |

## Key ZTE `.ko` Constants Already Verified
- **`soc_fan.ko`:** `GPIO 183` falling edge, 500 ms gate, 3 PPR (`rpm = pulses500 * 40`), max 10 stall retries; LPG `0xEB00` 25 kHz (`0x0C` 8-bit ticks `{35,70,105,140}`).
- **`haptic_86938.ko`:** `TMCFG = 0x5E`, `TRIM_LRA = 0x5D`, `RAMINIT = REG 0x45[2]`, SRAM `base_addr` in `0x2D/0x2E`, 170 Hz `REG 0x19 = 0x8D`, `REG 0x22 = 0x0F`.
- **`zte_led.ko`:** `IMAX` LUT (`logical 9 -> 0x0E = 40 mA`, NOT raw `0x09 = 4 mA`).
- **`zte_pump.ko` (`AW86320` @ `0x44`):** 1-byte reg + 16-bit Big-Endian, `REG 0x00 = 0xAAAA` -> `chipid == 0x6027`.
- **`fmtag.ko` (`FM19511` @ `0x57`):** Raw I2C (no reg prefix), max read `101 B`, max write `260 B`, VDD `pm8010m_l3` (`3300 mV`).
