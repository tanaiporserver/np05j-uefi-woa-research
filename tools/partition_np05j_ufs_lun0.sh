#!/system/bin/sh
# ==============================================================================
# partition_np05j_ufs_lun0.sh — Safe Reference Guide for Creating `esp` + `win`
# GPT Partitions on nubia REDMAGIC Astra (NP05J, SM8750 UFS 4.0 LUN0 = /dev/block/sda)
#
# RUN ONLY INSIDE TWRP / ORANGEFOX / LINUX RECOVERY (NEVER WHILE ANDROID IS MOUNTED!)
# ==============================================================================
#
# CRITICAL SAFETY RULES (Prevent EDL Brick on ZTE/nubia UFS):
#   1. ONLY ever touch LUN0 (/dev/block/sda, the main userdata LUN).
#      NEVER touch LUN1/LUN2 (XBL), LUN3, LUN4 (modem/persist/super), or LUN5!
#   2. ALWAYS back up the original GPT header first:
#        sgdisk --backup=/tmp/sda_gpt_backup.bin /dev/block/sda
#      and copy /tmp/sda_gpt_backup.bin to your PC via `adb pull` BEFORE resizing!
#   3. Make sure your `esp` partition is >= 512 MiB and your `win` partition is
#      >= the exact size used in build_fastboot_esp_win_img.ps1 (e.g., 24 GiB or 64 GiB).
#      (If `win` on LUN0 is larger than WinSizeGB in win.img, flash succeeds cleanly
#       and you can run `diskpart -> extend` inside Windows on first boot!)
#
# Interactive Step-by-Step (run manually in `adb shell` under Recovery):
#   1. Inspect current LUN0 layout & exact last sector of `userdata`:
#        parted /dev/block/sda unit s print
#   2. Back up GPT to PC:
#        sgdisk --backup=/tmp/sda_gpt_backup.bin /dev/block/sda
#        (on PC: adb pull /tmp/sda_gpt_backup.bin .)
#   3. Shrink `userdata` (example for 512 GB/1 TB NP05J — adjust END_MIB to leave
#      at least 64 GiB for Android userdata + 512 MiB for `esp` + desired GiB for `win`):
#        parted /dev/block/sda
#          (parted) unit MiB
#          (parted) print
#          (parted) rm <USERDATA_PART_NUM>
#          (parted) mkpart userdata ext4 <USERDATA_START_MIB> <NEW_USERDATA_END_MIB>
#          (parted) mkpart esp fat32 <NEW_USERDATA_END_MIB> <ESP_END_MIB>
#          (parted) set <ESP_PART_NUM> esp on
#          (parted) mkpart win ntfs <ESP_END_MIB> 100%
#          (parted) quit
#   4. Reformat shrunk Android userdata (if keeping dual-boot Android):
#        mke2fs -t ext4 /dev/block/by-name/userdata   # or format Data in Recovery
#   5. Reboot to Fastboot (bootloader) and flash the sparse 4Kn images:
#        fastboot flash esp esp.img
#        fastboot flash win win.img
#        fastboot boot boot-np05j.img
# ==============================================================================
echo "This file is a safe manual recovery reference — read and verify your exact"
echo "LUN0 (/dev/block/sda) partition numbers with 'parted /dev/block/sda print'"
echo "and back up GPT with 'sgdisk --backup' before executing any resize commands."
exit 1
