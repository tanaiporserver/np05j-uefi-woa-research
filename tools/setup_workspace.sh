#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="/home/antigravity/np05j-woa"
mkdir -p "$ROOT_DIR"/{tools,extracted,docs,windows-drivers}

echo "[1/5] Installing Ubuntu build, ACPI, DTB, and binary-analysis packages..."
sudo apt-get update -y
sudo apt-get install -y \
  build-essential clang lld llvm nasm uuid-dev \
  gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
  acpica-tools device-tree-compiler \
  mono-devel cabextract p7zip-full erofs-utils osslsigncode \
  python3-venv python3-pip gettext locales gnupg ca-certificates \
  curl git zstd xz-utils lz4 brotli jq

echo "[2/5] Installing Python analysis & UEFI build tools..."
python3 -m pip install --upgrade pip
python3 -m pip install pefile capstone pyelftools zstandard lz4 coloredlogs

echo "[3/5] Installing UEFIReader (Project-Silicium / MSMTools)..."
if [ ! -d "$ROOT_DIR/tools/UEFIReader" ]; then
  git clone --depth 1 https://github.com/MSMTools/UEFIReader.git "$ROOT_DIR/tools/UEFIReader" || \
  git clone --depth 1 https://github.com/2Petro/UEFIReader.git "$ROOT_DIR/tools/UEFIReader"
fi

echo "[4/5] Cloning Project-Silicium/Mu-Silicium (with submodules)..."
if [ ! -d "$ROOT_DIR/Mu-Silicium/.git" ]; then
  git clone --depth 1 https://github.com/Project-Silicium/Mu-Silicium.git "$ROOT_DIR/Mu-Silicium"
fi
cd "$ROOT_DIR/Mu-Silicium"
git submodule sync --recursive
git submodule update --init --recursive --jobs 4
python3 -m pip install -r pip-requirements.txt

echo "[5/5] Sparse-cloning WOA-Project/Qualcomm-Reference-Drivers (8480_CRD only)..."
if [ ! -d "$ROOT_DIR/Qualcomm-Reference-Drivers/.git" ]; then
  git clone --filter=blob:none --no-checkout --depth 1 \
    https://github.com/WOA-Project/Qualcomm-Reference-Drivers.git \
    "$ROOT_DIR/Qualcomm-Reference-Drivers"
  cd "$ROOT_DIR/Qualcomm-Reference-Drivers"
  git sparse-checkout init --cone
  git sparse-checkout set 8480_CRD
  git checkout
fi

echo "[DONE] Workspace setup completed at $ROOT_DIR"
