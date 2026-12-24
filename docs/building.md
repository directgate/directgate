[Back to README](../README.md)

# Building from source

If your platform is not covered by the [package repositories](../README.md#installation), or you want to audit and build the agent yourself, build it from source: install the dependencies, build, install.

> **Windows:** see [Building for Windows](windows.md) - MinGW-w64 cross-compilation from Linux/macOS or a native MSYS2 build, plus service installation and Windows-specific notes.

## 1. Install the dependencies

One command installs what every feature needs: terminal and files, X11 and Wayland desktop streaming, GPU and software H.264, and system audio.

Not every machine needs all of it. Leave out the packages of a feature you don't use, and the agent builds and runs without that feature:

| Feature                 | Debian / Ubuntu                                                                                   | Fedora                                                                                  |
|-------------------------|---------------------------------------------------------------------------------------------------|-----------------------------------------------------------------------------------------|
| Wayland desktop         | `libpipewire-0.3-dev libdbus-1-dev pipewire xdg-desktop-portal libwayland-client0 libxkbcommon0` | `pipewire-devel dbus-devel pipewire xdg-desktop-portal libwayland-client libxkbcommon` |
| X11 mouse and keyboard  | `libxtst6`                                                                                        | `libXtst`                                                                               |
| GPU encoding            | `libavcodec-dev libavutil-dev libavfilter-dev`                                                    | the three `pkgconfig(...)` names                                                        |
| Software H.264          | `libopenh264-dev`                                                                                 | `openh264`                                                                              |
| System audio            | `libopus0 libpulse0`                                                                              | `opus pulseaudio-libs`                                                                  |

Keep the rest. The compiler, CMake, git, pkg-config, OpenSSL and the X11 headers are always needed, even on a Wayland-only machine; on their own they give a headless server the terminal and files.

**Debian 12+ / Ubuntu 22.04+**

```bash
sudo apt install build-essential cmake git pkg-config libssl-dev \
    libx11-dev libxext-dev libxrandr-dev libxtst6 \
    libavcodec-dev libavutil-dev libavfilter-dev libopenh264-dev \
    libpipewire-0.3-dev libdbus-1-dev pipewire xdg-desktop-portal \
    libwayland-client0 libxkbcommon0 libopus0 libpulse0
```

On Ubuntu, OpenH264 is in the `universe` component, which desktop installs have on by default.

**Fedora**

```bash
sudo dnf install gcc gcc-c++ cmake git pkgconf-pkg-config openssl-devel \
    libX11-devel libXext-devel libXrandr-devel libXtst \
    'pkgconfig(libavcodec)' 'pkgconfig(libavutil)' 'pkgconfig(libavfilter)' openh264 \
    pipewire-devel dbus-devel pipewire xdg-desktop-portal \
    libwayland-client libxkbcommon opus pulseaudio-libs
```

The `pkgconfig(...)` names let dnf take Fedora's own FFmpeg headers, or RPM Fusion's if you already use its `ffmpeg`. `openh264` comes from the `fedora-cisco-openh264` repository, which Fedora enables by default. On RHEL, Rocky and AlmaLinux, enable EPEL and RPM Fusion first: FFmpeg is not in their base repositories.

**macOS**

```bash
xcode-select --install
brew install cmake openssl opus
```

**Other systems.** Install your distribution's packages for:

- **Building:** a C/C++ compiler, CMake 3.21 or newer, git, pkg-config, and the development headers of OpenSSL, X11 (with Xext and Xrandr), FFmpeg (libavcodec, libavutil, libavfilter), PipeWire 0.3 and D-Bus.
- **Running:** libXtst (mouse and keyboard on X11), OpenH264 (software H.264), libopus and libpulse (system audio). On Wayland, also the PipeWire daemon, xdg-desktop-portal with your desktop's portal backend, libwayland-client and libxkbcommon.

**GPU encoding** also needs your GPU's video driver: VA-API on Intel and AMD (`intel-media-va-driver` or `mesa-va-drivers` on Debian and Ubuntu; `libva-intel-media-driver` on Fedora, and for AMD RPM Fusion's `mesa-va-drivers-freeworld`), or the proprietary driver on NVIDIA. Without one, the agent encodes on the CPU with OpenH264.

## 2. Build

```bash
# Clone with submodules (or run the submodule command after a plain clone)
git clone --recurse-submodules https://github.com/directgate/directgate.git
cd directgate
git submodule update --init --recursive   # only needed if you cloned without --recurse-submodules

# Configure and build
cmake -B build
cmake --build build -j
```

The configure step applies the fixes in [patches/](../patches/README.md) to the bundled libjuice before building it, which is one reason git is needed. The git program is needed, not a repository: a copy of the checkout, whose submodules' `.git` files point at nothing, is patched too. Afterwards `git status` shows `libdatachannel` with modified content; that is the patch, and it is expected.

This produces:

| Binary | Path               | Description                      |
|--------|--------------------|----------------------------------|
| Agent  | `build/directgate` | PTY agent                        |
| Client | `build/dg`         | CLI terminal client              |

With every dependency in place, the `cmake -B build` output includes:

```
-- GPU desktop encoding: enabled (...)
-- Wayland zero-copy encoding: enabled (...)
-- Wayland desktop streaming: enabled (...)
```

A `disabled` line names what is missing.

## 3. Install

```bash
sudo make -C build install
```

This installs the `directgate` and `dg` binaries plus a system service that runs the agent **as the installing user** (not root). The user and home directory are detected at install time (`$SUDO_USER`, falling back to `$USER`) and substituted into the service template. On Linux, the installer also detects the active X11 authority file from the environment, GDM, LightDM, `~/.Xauthority`, or the user's graphical session, so the generated unit does not hardcode a display manager.

**Linux** - binaries to `/usr/bin`, and a systemd unit from [misc/directgate-agent.service](../misc/directgate-agent.service):

```
/usr/bin/directgate, /usr/bin/dg
/etc/systemd/system/directgate-agent.service
```

Once the agent is [paired](../README.md#pairing-with-your-account) and its config exists, enable and start it:

```bash
sudo systemctl enable directgate-agent
sudo systemctl restart directgate-agent
```

**macOS** - `/usr/bin` is read-only (SIP), so binaries go to `/usr/local/bin`, and a launchd daemon is installed from [misc/io.directgate.agent.plist](../misc/io.directgate.agent.plist):

```
/usr/local/bin/directgate, /usr/local/bin/dg
/Library/LaunchDaemons/io.directgate.agent.plist
```

Load it once the agent is paired:

```bash
sudo launchctl load -w /Library/LaunchDaemons/io.directgate.agent.plist
```

To install the binaries or the service unit elsewhere, override the paths at configure time:

```bash
# Linux
cmake -B build -DDIRECTGATE_INSTALL_BINDIR=/usr/local/bin -DDIRECTGATE_SYSTEMD_DIR=/etc/systemd/system
# macOS
cmake -B build -DDIRECTGATE_INSTALL_BINDIR=/opt/homebrew/bin -DDIRECTGATE_LAUNCHD_DIR=/Library/LaunchDaemons
```

> On macOS, installing via [Homebrew](../README.md#installation) is the recommended path - the formula sets up the same launchd service automatically (`brew services start directgate`).

## What each dependency does

For H.264 desktop streaming on Linux the agent loads `libopenh264.so` at runtime (it is not a build dependency - only the vendored API headers are compiled in). Install the [Cisco OpenH264](https://github.com/cisco/openh264) binary through your distribution (`openh264` on Fedora via the `fedora-cisco-openh264` repository) or point `DIRECTGATE_OPENH264_LIB` at the library path. Without it, desktop sessions fall back to the raw RGBA pipeline.

Linux desktop sessions prefer the **GPU** encoder when one is usable (NVENC, VAAPI, QSV, AMF or V4L2 M2M), reached through libavcodec. If the `libavcodec`/`libavutil` development headers are present at configure time - `ffmpeg-devel` on Fedora, `libavcodec-dev libavutil-dev` on Debian/Ubuntu - CMake reports `GPU desktop encoding: enabled` and compiles the support in; the libraries themselves are dlopen'd at runtime and never linked, so they stay optional and add no package dependency. Building without those headers, or running on a host with no libavcodec, no GPU or no usable encoder, simply keeps the OpenH264 software path. Set `DIRECTGATE_HWENC=0` to force software encoding, or `DIRECTGATE_HWENC_ENCODER=h264_vaapi` to pin one.

`libavfilter`'s headers (`libavfilter-dev`, part of `ffmpeg-devel`) are looked for alongside and are equally optional: they add the GPU post-processor that the Wayland zero-copy path needs to convert an imported DMA-BUF into something the encoder takes, and CMake reports `Wayland zero-copy encoding: enabled` when they are there. Without them everything else builds and runs unchanged and the compositor is simply never asked to export its frames - see [Desktop streaming on Linux](linux.md#wayland-sessions). `DIRECTGATE_HWENC_ZEROCOPY=0` turns it off at run time.

### Talking to more than one libavcodec

The struct layouts come from the build-time headers, so one compiled encoder only accepts a runtime libavcodec with the *same major soname* - a mismatch is treated like "not installed" and falls back to software, silently. A single build would therefore reach the GPU only on hosts running the same FFmpeg generation as the machine that built it.

A binary meant to run on machines other than the one that built it can carry several instead. [`misc/ffmpeg-headers.sh`](../misc/ffmpeg-headers.sh) populates a directory with one FFmpeg public-header tree per major, and `DIRECTGATE_HWENC_HEADERS` points CMake at it:

```
<dir>/58/libavcodec/*.h   <dir>/58/libavutil/*.h   <dir>/58/libavfilter/*.h
<dir>/59/...              <dir>/60/...   <dir>/61/...   <dir>/62/...
```

`desktop/hwenc.c` is then compiled once against each tree and `desktop/hwenc_abi.c` selects the variant matching whatever the host has, newest first. Nothing is linked or redistributed - the host's own FFmpeg is still what gets loaded, so VAAPI and QSV keep using the drivers that distribution configured, and the binary grows by a few tens of kilobytes per major.

| libavcodec | libavutil | FFmpeg | Covers                               |
|------------|-----------|--------|--------------------------------------|
| 58         | 56        | 4.4    | Debian 11, Ubuntu 20.04 / 22.04, EL8 |
| 59         | 57        | 5.1    | Debian 12, EL9                       |
| 60         | 58        | 6.1    | Ubuntu 24.04                         |
| 61         | 59        | 7.1    | Debian 13, current Fedora            |
| 62         | 60        | 8.0    | rolling releases moving to FFmpeg 8  |

```sh
./misc/ffmpeg-headers.sh /tmp/ffmpeg-headers
cmake -B build -DDIRECTGATE_HWENC_HEADERS=/tmp/ffmpeg-headers
```

The trees are ordinary `libavcodec/`, `libavutil/` and `libavfilter/` directories from an FFmpeg release tarball, plus a `libavutil/avconfig.h` (two macros, which FFmpeg's `configure` normally generates) - so a distribution's own `-dev` package works just as well if you symlink it in. CMake takes whatever majors it finds, so adding one as distributions move on means another release line in that script plus the matching pair of `#if` blocks in `hwenc_abi.c`.

A plain `cmake -B build` passes no header trees and keeps the single-variant behaviour, compiled against whatever FFmpeg is installed - which is what you want on a machine that only has to run its own build.

Two switches guard this for release builds, and the `hwenc-abi` CI job exercises both on every push. `-DDIRECTGATE_REQUIRE_HWENC=ON` fails at configure time when no FFmpeg headers are found at all, instead of quietly producing a permanently software-only binary - the decision is baked in at compile time and no user can repair it afterwards. And the `hwenc_abi_smoke` test loads the build machine's own libavcodec through the dispatcher, so a variant that compiles but cannot be selected fails too; on a machine with a usable GPU it goes on to build the whole Wayland zero-copy chain - libavfilter, the post-processor graph and an encoder opened on its frame pool - which is the part with the most that can differ between hosts.

On macOS and Windows desktop streaming uses only OS components (ScreenCaptureKit + VideoToolbox, and DXGI Desktop Duplication + Media Foundation respectively) - nothing extra to install; see [Building for Windows](windows.md#desktop-streaming) for the Windows specifics.

Desktop **system-audio** streaming encodes with `libopus`. On Linux and macOS it is loaded at runtime (`DIRECTGATE_OPUS_LIB` overrides the search; `libopus.so`/`libopus.dylib`) and is optional - a missing library just reports audio `unavailable`. On Windows there is no package manager, so libopus is **linked statically** into the exe (see [Building for Windows](windows.md#opus-for-windows-one-time)) and is always present. Capture uses the OS output loopback: `libpulse` for the PulseAudio / PipeWire default-sink monitor on Linux (`DIRECTGATE_AUDIO_SOURCE` overrides the source), WASAPI on Windows, and ScreenCaptureKit on macOS (13+, sharing the screen-recording permission the video path already needs) - nothing extra to install for the Windows or macOS capture side. When the capture source is missing the session still streams video and audio just reports `unavailable`. On a headless Linux host install your distribution's `libopus` and `pulseaudio-libs` / `libpulse` packages to enable it.

[libxutils](https://github.com/kala13x/libxutils) and [libdatachannel](https://github.com/paullouisageneau/libdatachannel) are included as git submodules and built automatically - there is no separate system-wide WebRTC dependency to install. libdatachannel is linked **statically**, so the resulting binaries are self-contained.

## Tests

A set of smoke tests can be built and run with CTest:

```bash
./tests/run-smoke.sh
```

Valgrind can be used to run the tests under memory checking:

```bash
./tests/run-valgrind.sh
```

AddressSanitizer and UndefinedBehaviorSanitizer can be used to run the tests under memory checking:

```bash
./tests/run-sanitizers.sh
```

The script configures the build with `-DDIRECTGATE_BUILD_TESTS=ON`, builds the test executables, and runs them through `ctest`.

Line and branch coverage of the smoke tests needs GCC:

```bash
./tests/run-coverage.sh
./tests/report-coverage.py
```

`-DDIRECTGATE_ENABLE_COVERAGE=ON` instruments DirectGate's own sources at `-O0`; libxutils and libdatachannel are left as they are. Each test compiles its own copy of the sources it needs, so the report counts a line as executed, and a branch as taken, when any copy did. It writes the per-file table to `build-coverage/coverage-report/summary.md` and lists the lines never executed and the branches never taken in `uncovered.txt` next to it. CI runs both on every push and pull request (`.github/workflows/coverage.yml`), shows the table on the run's summary page and keeps the report as the `agent-coverage` artifact.

The tests labeled `e2e` run the real `directgate` and `dg` binaries against an enrollment API and a relay played by the test over TLS, the client on a pseudo terminal. `wayland_portal_bus_smoke` starts a private `dbus-daemon` (with no service directories, so nothing installed can be activated onto it) and plays the desktop portal on it - also the RemoteDesktop-less portal of a wlroots desktop; it skips where `dbus-daemon` is missing. `wayland_wlr_smoke` starts a real wlroots compositor headless in a private runtime directory (`WLR_BACKENDS=headless`, `WLR_RENDERER=pixman`, two screens) and drives the wlroots backend against it - screen copies, idle pacing, pointer, keyboard, spare keys for other scripts and the compositor exiting - with a client that checks what arrives. It takes the compositor from `DIRECTGATE_WLR_COMPOSITOR` or the first `labwc` or `sway` on `PATH` (sway needs no Xwayland, labwc does) and skips without one.

`desktop_x11_smoke` runs the X11 desktop against private Xvfb servers: capture on the H.264 and raw paths - the frame the encoder is handed (seen through a linker `--wrap` of the converter) and the raw frames are compared with the screen, at its own size and scaled, and raw frames are also converted from images built in memory in the byte orders, depths and channel layouts Xvfb never sends - RandR display modes, XTest input checked from a second X connection, and screens without MIT-SHM or RandR and at 16 and 30 bits. It takes Xvfb from `DIRECTGATE_XVFB` or `PATH` (`xorg-x11-server-Xvfb` on Fedora, `xvfb` on Debian) and skips without one; `session_lifetime_smoke` uses the same server for its desktop-mode case and leaves that case out without one. Neither ever uses the display it was started from. Set `DIRECTGATE_XVFB_LOG` to a directory to keep each server's own log. `trust_store_smoke`, and the display-scan case of `desktop_x11_smoke`, run in a child with private user and mount namespaces so empty directories can cover the real ones; they skip where unprivileged user namespaces are off.

`yuv_smoke` compares the desktop resize and colour conversion in `yuv.c` - the SSE2 forms on x86-64, the NEON forms on 64-bit ARM - with a verbatim copy of the scalar loops, over every small size and stride padding and over desktop geometries; `yuv_scalar_smoke` runs the same checks against a `DIRECTGATE_YUV_SCALAR` build, the loops armhf and SSE2-less x86 keep. Both also check that refused arguments write nothing and, where the linker can wrap `malloc`, that a scale whose working memory cannot be had leaves the frame as it was. No CI lane runs on 64-bit ARM, so after changing a NEON kernel run `yuv_smoke` on an arm64 host (a Raspberry Pi will do).

`transfer_digest_smoke` sends files of every size that matters to SHA-256 - empty, one byte, either side of the 55/56/64 byte padding edges, either side of a 64 KB chunk and across several - from a sender into a receiver, checks the digest in `file/end` and the bytes the receiver keeps, and has the receiver refuse each size with one bit of the digest flipped. On Linux it also wraps OpenSSL's digest calls with the linker: a context or an init that fails leaves the transfer to libxutils with nothing changed on the wire, an update or a final that fails fails the transfer, and every context a transfer takes is counted back. `openssl_alloc_smoke` runs a whole transfer with each of libcrypto's allocations failed in turn, and the file has to arrive whole every time.

`hwenc_smoke` drives whatever GPU encoders the machine has, and is labeled `gpu`. Valgrind cannot follow memory a GPU driver fills through its ioctls and reports reads inside the closed NVIDIA and Intel libraries as uninitialised, so the valgrind lane leaves `gpu` tests out; they run in the other lanes. Under the sanitizers the test keeps memory-error checking but not the leak report: NVIDIA's CUDA and VAAPI stack keeps frames and state for the life of the process from code without symbols. Run it with `LIBVA_DRIVER_NAME=iHD DIRECTGATE_HWENC_ENCODER=h264_vaapi` to see the agent's own encoder path leak-free on an Intel GPU.

`juice_rebinding_smoke` runs libjuice's NAT rebinding tests, which [patches/libjuice](../patches/README.md) adds, against the libjuice the agent links, and is labeled `external-webrtc` too. `juice_opening_smoke` does the same with its test of which side's NAT sees a packet first: two agents connect through NATs, played by the test, that turn away a side the other one reached first. `patches_smoke` checks the configure step that applies the patches; it is a CMake script, labeled `script`, which the valgrind lane leaves out since valgrind would only be looking at CMake.

`webrtc_peer_smoke` creates two local peers and is labeled `external-webrtc`. It remains part of the default suite. At the pinned dependency revisions it exposes sanitizer defects in the unmodified `libdatachannel` dependency tree. To report the other tests separately, use `ctest --test-dir build-sanitizers -LE external-webrtc --output-on-failure`. An excluded peer test is not evidence that the full transport is sanitizer clean.

For coverage-guided fuzzing of the JSON, protocol, WebSocket, RTCP and SDP parsers and of the replay counter check every decrypted message passes (`DirectGate_Proto_CheckCC`, whose in-place read of a flat header is checked against the parsed one), with log messages formatted and dropped so that a log argument pointing at freed memory is caught as well:

```sh
./tests/run-fuzz.sh
```

`FUZZ_TIME` is the wall clock budget in seconds (default 60), `FUZZ_CORPUS` the corpus directory to grow (default `build-fuzz/corpus`) and `FUZZ_ARTIFACTS` where crash, leak and timeout reproducers are written (default `build-fuzz/artifacts`). Replay one with `build-fuzz/tests/fuzz_wire <file>`. After each run the corpus is minimized with `-merge=1`, so it can be carried from run to run without growing without bound.

CI runs the script on every push and pull request for 10 minutes against a corpus cached from earlier runs (`.github/workflows/fuzz.yml`); a reproducer from a failing run is uploaded as a workflow artifact. A longer budget can be requested by dispatching the workflow manually.

The same build and run by hand:

```sh
cmake -S . -B build-fuzz -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DDIRECTGATE_BUILD_TESTS=ON -DDIRECTGATE_ENABLE_SANITIZERS=ON \
  -DDIRECTGATE_BUILD_FUZZERS=ON -DCMAKE_BUILD_TYPE=Debug
cmake --build build-fuzz --target fuzz_wire -j4
mkdir -p build-fuzz/corpus
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 \
  build-fuzz/tests/fuzz_wire build-fuzz/corpus -max_total_time=60 -max_len=65536
```

ThreadSanitizer needs a separate build, without AddressSanitizer:

```sh
cmake -S . -B build-tsan -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DDIRECTGATE_BUILD_TESTS=ON -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS=-fsanitize=thread -DCMAKE_CXX_FLAGS=-fsanitize=thread
cmake --build build-tsan --target webrtc_queue_smoke search_smoke audio_lifecycle_smoke \
  session_lifetime_smoke client_io_smoke token_refresh_smoke -j4
TSAN_OPTIONS=halt_on_error=1 ctest --test-dir build-tsan --output-on-failure \
  -R '^(webrtc_queue_smoke|search_smoke|audio_lifecycle_smoke|session_lifetime_smoke|client_io_smoke|token_refresh_smoke)$'
```

`token_refresh_smoke` hands an in-session token refresh to its worker thread and takes the answer back on the loop,
against an in-process HTTPS API that holds its answer.

Where the D-Bus development headers are installed, add `wayland_portal_smoke` to both lists: it cancels a portal wait from a second thread.

