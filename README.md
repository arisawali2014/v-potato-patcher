# v-potato-patcher

Auto-patcher for **Voicemeeter Potato 3.1.2.2 (64-bit / Windows)**.

- Disables the automatic `"Still Evaluating"` evaluation popup (both at startup and the 12-hour reminder).
- Applies small main-window status-label customizations.
- Persistent on-disk patch — **no launcher**, no Python/Frida needed when Voicemeeter runs.
- The original executable is preserved as `voicemeeter8x64.exe.orig` and is still used at startup for the self-hash/resource decryption, so Voicemeeter's internal checks keep passing.

## Requirements

- 64-bit Windows.
- Python 3.8+ (run from Terminal / PowerShell / CMD).
- **Voicemeeter Potato 3.1.2.2 64-bit** installed at the default path:

  ```
  C:\Program Files (x86)\VB\Voicemeeter\voicemeeter8x64.exe
  ```

  Supported original exe SHA-256:

  ```
  738c876013eaa7ef09c42c4f156b68fbe98a8eb702160ec920d855ce2e8fb2bd
  ```

- Administrator privileges (UAC). The script requests elevation automatically; alternatively, open a terminal as Administrator.

## Usage

```powershell
git clone https://github.com/arisawali2014/v-potato-patcher
cd v-potato-patcher
python patcher.py
```

Or if Voicemeeter is installed elsewhere:

```powershell
python patcher.py --exe "D:\path\to\voicemeeter8x64.exe"
```

If Voicemeeter is running, the patcher closes it gracefully first. After patching, launch Voicemeeter Potato normally from its shortcut/Start Menu.

### Check status

```powershell
python patcher.py --check
```

### Restore original (unpatch)

```powershell
python patcher.py --restore
```

## What gets patched in the exe (v3.1.2.2 x64)

| File offset | RVA | Change |
|---|---|---|
| `0x24D8E` | `0x2598E` | `7D 0F` → `90 90` (skip the automatic evaluation popup branch) |
| `0x1201AB` | `0x120DAB` | `call 0x10000` → `call stub` (redirect self-hash to `.orig`) |
| `0x1346FE` | `0x1352FE` | Stub: replace path argument with `voicemeeter8x64.exe.orig`, then `jmp 0x10000` |
| `0x147CF0` | `0x1494F0` | Status label line 1 replacement |
| `0x13677B` | `0x137F7B` | Status label line 2 string in `.rdata` padding |
| `0x11FAF0` | `0x1206F0` | Status label line 2 draw block |

Patched exe SHA-256 (default path):

```
a4f822d8919adc963756fd027607a791090aa8a54ebc43d0a269d55af89735c8
```

## Important

- **Do not delete `voicemeeter8x64.exe.orig`** in the Voicemeeter folder. The startup self-hash stub needs it; if it is missing, Voicemeeter fails to start.
- This patch is specific to version **3.1.2.2 64-bit**. If Voicemeeter updates, the exe is overwritten and the patcher refuses to patch the new version (it will not blindly overwrite files).
- 32-bit (`voicemeeter8.exe`) is not supported.
- Manual `"About / Registration info..."` still works; only the automatic popups are disabled.
- Revert: run `python patcher.py --restore` (or manually copy `voicemeeter8x64.exe.orig` to `voicemeeter8x64.exe` as Administrator), then restart Voicemeeter.

## Disclaimer

Unofficial project, not affiliated with VB-Audio Software. Voicemeeter is donationware by VB-Audio — if you find it useful, support the original developer.
