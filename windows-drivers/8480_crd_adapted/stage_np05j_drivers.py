#!/usr/bin/env python3
"""
Wrapper entrypoint delegating to the full 100-package HP SC8480XP -> SM8750
universal porting, binary patching, INF adaptation, firmware pairing, and
SHA-256 test-signing engine at tools/sc8480_porter/port_all_sc8480_to_sm8750.py.
"""

import subprocess
import sys
from pathlib import Path

PORTER = Path("/home/antigravity/np05j-woa/tools/sc8480_porter/port_all_sc8480_to_sm8750.py")

if __name__ == "__main__":
    sys.exit(subprocess.run([sys.executable, str(PORTER), *sys.argv[1:]]).returncode)
