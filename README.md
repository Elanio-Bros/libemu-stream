# libemu-stream

**libemu-stream** is a standalone, emulator-agnostic C/C++ shared library (`libemu-stream.dll` / `.so` / `.dylib`) that implements a lightweight **Moonlight / GameStream Host** designed specifically for streaming a console's **second screen** (such as the Wii U GamePad in Cemu, and later 3DS/DS emulators [Under Analysis]) directly to client **Moonlight**.

---

## Why libemu-stream? (Core Concepts)

Dual-screen consoles (Wii U, Nintendo 3DS, Nintendo DS) lose a big part of their experience when both screens are forced onto a single monitor. Instead of capturing your OS desktop (like Sunshine or OBS) or duplicating heavy streaming code inside every emulator, **libemu-stream** uses a clean, decoupled architecture:

```text
┌──────────────────────────────┐        Pure C ABI v1        ┌──────────────────────────────┐       Moonlight / GameStream       ┌──────────────────────────────┐
│   Emulator (Cemu / 3DS / DS) │ ─────── Video + Audio ────▶ │        libemu-stream         │ ─────── H.264 + Opus (UDP) ──────▶ │       Moonlight Client       │
│  (Zero heavy streaming deps) │ ◀── Touch + Gyro + Pad ──── │  (Standalone .dll / .so)     │ ◀── Touch / Pen / Gyro / Pad ───── │ (Phone, Tablet, Switch, PC)  │
└──────────────────────────────┘                             └──────────────────────────────┘                                    └──────────────────────────────┘
```

- **Zero OS Screen Capture:** Frames come directly from the emulator's GPU pipeline (even with the GamePad window closed) and audio comes directly from the secondary-screen PCM stream.
- **Pure C ABI v1 (`include/emu_stream.h`):** No C++ types, STL, or exceptions across the boundary. Any emulator can load it dynamically at runtime (`LoadLibraryExW` / `dlopen`) without adding FFmpeg, Opus, or networking dependencies to its own build.
- **Capability-Driven UI (`EMU_STREAM_CAP_*`):** The emulator discovers what the library supports (encoders, PIN pairing, mDNS, touch, gamepad, motion) and adapts its settings UI automatically.
- **Coexists with Sunshine:** Automatically detects if default GameStream ports (`47989`) are already in use by Sunshine and falls back cleanly (`47989 → 48089 → 48189`).
- **Multi-Device Input:** Supports native touchscreen (`SS_TOUCH`), stylus/pen (`SS_PEN`), aspect-ratio-calibrated absolute mouse (`MOUSE_MOVE_ABS`), trackpad (`MOUSE_MOVE_REL`), gamepad buttons/sticks, and 100 Hz gyroscope/accelerometer motion (`IDX_SET_MOTION_EVENT`).

---

## Emulator Support Roadmap

- [ ] 🚧 **Cemu (Wii U — GamePad / DRC)** — Supported via the Cemu GamePad Stream fork (Vulkan & OpenGL windowless capture, DRC audio, touch, buttons, gyroscope, and *Ignore stream buttons* mode).
- [ ] **Nintendo 3DS (Azahar / Citra)** — *Under Analysis* (bottom touch screen + gyro/accel via `screen_id`).
- [ ] **Nintendo DS (melonDS)** — *Under Analysis* (bottom touch screen via `screen_id`).

### Platform & Client Support

| Host OS | Status | Encoders |
|---|---|---|
| **Windows (x64)** | ✅ Supported (`libemu-stream.dll`) | AMD AMF, NVIDIA NVENC, Intel QSV, x264 |
| **Linux (x64)** | ✅ Supported (`libemu-stream.so`) | System FFmpeg (x264 / HW encoders) |
| **macOS** | ⏳ Planned (`libemu-stream.dylib`) | — |

**Tested Moonlight Clients:** Android smartphones/tablets, Nintendo Switch (Moonlight-Switch), PC/Laptop, and other Moonlight-compatible devices.

---

## Installation

### Windows (x64)
1. Download `libemu-stream-windows-x64.zip` from [Releases](../../releases).
2. Extract `libemu-stream.dll` into your emulator's plugin folder:
   - `<CemuFolder>\plugins\gamepad\libemu-stream.dll` *(recommended)*
   - or `<CemuFolder>\plugins\libemu-stream.dll`
   - or directly next to `Cemu.exe`.
3. Open Cemu → **Options → General settings → GamePad Streaming**, enable the stream, and pair with Moonlight using the 4-digit PIN.
4. *(If your firewall blocks incoming LAN connections)* Run in PowerShell as Administrator:
   ```powershell
   New-NetFirewallRule -DisplayName "EmuStream (TCP)" -Direction Inbound -Protocol TCP -LocalPort 47984,47989,48010,48084,48089,48110 -Action Allow
   New-NetFirewallRule -DisplayName "EmuStream (UDP)" -Direction Inbound -Protocol UDP -LocalPort 47998-48000,48098-48100,5353 -Action Allow
   ```

### Linux (x64)
1. Install runtime libraries (Debian / Ubuntu):
   ```bash
   sudo apt install libavcodec-dev libavutil-dev libswscale-dev libopus0 libssl3
   ```
2. Download `libemu-stream-linux-x64.tar.gz` from [Releases](../../releases).
3. Extract `libemu-stream.so` into:
   - `<CemuFolder>/plugins/gamepad/libemu-stream.so` *(recommended)*
   - or `<CemuFolder>/plugins/libemu-stream.so`.
4. Open Cemu → **Options → General settings → GamePad Streaming**, enable the stream, and pair with Moonlight.

> **Tip for Touchscreen Devices (Phones / Tablets / Switch):** In your Moonlight app settings, disable **"Use touchscreen as a trackpad"** (enable native **Touchscreen** mode) so touches map 1:1 to the GamePad screen.

---

## Building from Source

### Windows (x64)
**Prerequisites:** Visual Studio 2022 / Build Tools (MSVC x64, C++20), CMake 3.21+, Ninja, Git, and [vcpkg](https://github.com/microsoft/vcpkg).

```powershell
# 1. Clone third-party C libraries
mkdir third_party
git clone --depth 1 https://github.com/cgutman/enet.git third_party/enet
git clone --depth 1 https://github.com/sleepybishop/nanors.git third_party/nanors
git clone --depth 1 https://github.com/mjansson/mdns.git third_party/mdns

# 2. Install vcpkg dependencies (static x64)
vcpkg install --triplet x64-windows-static

# 3. Configure & build
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target emu-stream
```
Output: `build/libemu-stream.dll`

### Linux (x64 — Ubuntu / Debian)
```bash
# 1. Install dependencies
sudo apt-get update
sudo apt-get install -y build-essential cmake ninja-build pkg-config git \
  libavcodec-dev libavutil-dev libswscale-dev libopus-dev libssl-dev nlohmann-json3-dev

# 2. Clone third-party C libraries
mkdir -p third_party
git clone --depth 1 https://github.com/cgutman/enet.git third_party/enet
git clone --depth 1 https://github.com/sleepybishop/nanors.git third_party/nanors
git clone --depth 1 https://github.com/mjansson/mdns.git third_party/mdns

# 3. Configure & build
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target emu-stream
```
Output: `build/libemu-stream.so`

---

## Automated Releases

Pushing a version tag (`v*`, e.g. `git tag v0.6.0 && git push origin v0.6.0`) triggers `.github/workflows/release.yml`, automatically building **Windows x64** and **Linux x64** binaries, generating `SHA256SUMS.txt`, and publishing a GitHub Release.

## License

GPL-3.0-or-later (required by FFmpeg GPL / `libx264`).
