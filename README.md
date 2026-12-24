# libemu-stream

**libemu-stream** is a standalone, emulator-agnostic C/C++ shared library (`libemu-stream.dll` / `.so` / `.dylib`) that implements a lightweight **Moonlight / GameStream Host** designed specifically for streaming a console's **second screen** (such as the Wii U GamePad in Cemu, and later 3DS/DS emulators) directly to smartphones, tablets, handhelds (Nintendo Switch, Steam Deck), or secondary PCs running **Moonlight**.

## Features

- **Pure C ABI v1** (`include/emu_stream.h`) — zero C++ types across the boundary, capability-driven UI flags (`EMU_STREAM_CAP_*`), and optional `SetOption` extension.
- **Hardware-accelerated H.264 encoding** via FFmpeg (`h264_amf`, `h264_nvenc`, `h264_qsv`, with `libx264` software fallback).
- **Opus 48 kHz / 5 ms audio** with 4+2 Reed-Solomon FEC (`nanors`).
- **Encrypted GameStream protocol** — 5-phase PIN pairing (RSA-2048 + mTLS), `rtspenc://` AES-128-GCM, Video/Audio UDP RTP + FEC, and 48-channel ENet control stream.
- **Multi-device input** — native touchscreen (`SS_TOUCH`), stylus/pen (`SS_PEN`), aspect-ratio-calibrated absolute mouse (`MOUSE_MOVE_ABS`), relative mouse/trackpad (`MOUSE_MOVE_REL`), gamepad buttons/sticks, and gyroscope/accelerometer motion (`IDX_SET_MOTION_EVENT` at 100 Hz).
- **Automatic port fallback** — coexists side-by-side with Sunshine (`47989 -> 48089 -> 48189`).

## Installation (Cemu Fork)

1. Download `libemu-stream-windows-x64.zip` from [Releases](../../releases).
2. Extract `libemu-stream.dll` into your Cemu folder under:
   - `plugins/gamepad/libemu-stream.dll` *(recommended)*, or
   - `plugins/libemu-stream.dll`, or
   - directly next to `Cemu.exe`.
3. Open Cemu → **Options → GamePad Stream** (or **Options → General settings → GamePad Streaming**).

## Building from Source (Windows x64)

### Prerequisites
- Visual Studio 2022 / Build Tools (MSVC x64, C++20)
- CMake 3.21+, Ninja, Git, and [vcpkg](https://github.com/microsoft/vcpkg)

### Steps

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

The output library is generated at `build/libemu-stream.dll`.

## Automated Releases

Pushing a version tag (`v*`, e.g., `git tag v0.6.0 && git push origin v0.6.0`) automatically triggers `.github/workflows/release.yml`, which compiles `libemu-stream.dll` for Windows x64, generates `SHA256SUMS.txt`, and publishes a GitHub Release.

## License

GPL-3.0-or-later (required by FFmpeg GPL / `libx264`).
