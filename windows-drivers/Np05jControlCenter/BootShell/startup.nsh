@echo -off
echo "NP05J SM8750 BootShell Auto-Guard (INTSTEERING + HYPM + I2C8)"
for %d in fs0 fs1 fs2 fs3 fs4 fs5
  if exist %d:\EFI\NP05J\Np05jBootShell.efi then
    %d:\EFI\NP05J\Np05jBootShell.efi
  endif
endfor
for %d in fs0 fs1 fs2 fs3 fs4 fs5
  if exist %d:\EFI\Microsoft\Boot\bootmgfw_orig.efi then
    %d:\EFI\Microsoft\Boot\bootmgfw_orig.efi
  endif
  if exist %d:\EFI\Microsoft\Boot\bootmgfw.efi then
    %d:\EFI\Microsoft\Boot\bootmgfw.efi
  endif
endfor
