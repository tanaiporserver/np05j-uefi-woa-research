# NP05J (nubia REDMAGIC Astra / SM8750P) WoA UEFI & Driver Research

Clean source repository for bringing up Windows 11 ARM64 (EL1) on the **nubia REDMAGIC Astra (NP05J / Qualcomm SM8750P "sun" / Pakala)**.

## Repository Layout

- `uefi/` — Exported NP05J UEFI/ACPI overlay (`uefi/overlay/`), upstream diffs (`uefi/patches/`), and pinned upstream commit references (`uefi/UPSTREAM_REFS.md`) for `Mu-Silicium`, `Mu_Basecore`, and `Silicium-ACPI`.
- `windows-drivers/` — Custom Windows 11 ARM64 KMDF/UMDF/WDM drivers and utilities (source, `.inf`, `.rc`), including `qcpep8750`, `Np05jAudioAmp`, `Np05jDisplayCtrl`, `Np05jRgbLed`, `Np05jHaptics`, `Np05jButtonsHall`, `SynapticsTcmSpi`, `Np05jThermalPerf`, `Np05jChargeBypass`, `Np05jSmmu500`, `Np05jSmmuv2`, `Np05jIddDisplay`, and related tooling.
- `tools/` — Linux cross-build scripts (`build_custom_wdf_linux.py`, `build_ppmsettings_8750_ppkg.py`, etc.), binary patchers/analyzers, ACPI/DTBO helpers, and packaging scripts.
- `docs/` — Architecture notes, bring-up logs, and subsystem research documentation.
- `.agents/` & `AGENTS.md` — Project automation skills, workspace conventions, and reverse-engineering safety rules.

## Excluded Artifacts

Per repository hygiene and security rules, vendor dumps, build outputs, third-party redistributables, compiled binaries, and signing keys (`extracted/`, `out/`, `scratch/`, `Qualcomm-Reference-Drivers/`, `Mu-Silicium/`, `*.key`, `*.pem`, `*.sys`, `*.dll`, `*.exe`, `*.cat`, `*.img`, etc.) are excluded via `.gitignore`.
