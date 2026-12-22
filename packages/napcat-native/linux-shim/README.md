# Linux QQ environment compatibility shim

`env-shim.c` is a Linux-only `LD_PRELOAD` shim for the QQ process tree. It covers
environment signals that the prebuilt `napi2native` bypass cannot fully handle.

## Build

```bash
pnpm run build:linux-shim
```

The build script compiles:

- `libqq-compat.linux.x64.so`
- `libqq-compat.linux.arm64.so` (when `aarch64-linux-gnu-gcc` is available)

Output files live next to the source and are copied into the Shell package at:

```text
native/linux-shim/libqq-compat.linux.<arch>.so
```

`pnpm run build:shell` runs the shim build automatically on Linux.

## Usage

Inject it only into the QQ process tree, for example:

```bash
export LD_PRELOAD=/opt/QQ/resources/app/napcat/native/linux-shim/libqq-compat.linux.arm64.so
/opt/QQ/qq --no-sandbox -q 123456789
```

Optional data files, searched in `NAPCAT_LINUX_SHIM_DIR`, the `.so` directory,
its parent directory, and `/root/.local/share/qq-headed-lock`:

- `kernel-release` — fake `uname -r`
- `kernel-version` — fake `uname -v`
- `mac-address` — fake interface MAC (`02-07-2a-b3-17-de` or colon form)

If no files are present, the shim uses a default Ubuntu kernel string and tries
to read the MAC from QQ's `machine-info` file.

## What it covers

- `uname` release/version spoof
- `/proc/self/exe` path sanitizing only for NapCat's `napi2native` caller
- `/proc/1/{cmdline,comm,cgroup,environ,status}` and `/proc/self/cgroup`
- `/proc/self/mountinfo`, `/proc/self/mounts`, `/proc/mounts`
- `/proc/net/dev`, `/proc/net/route`, `/proc/net/if_inet6`, `/proc/net/arp`
- `getifaddrs`, `if_nameindex`, `/sys/class/net` directory filtering
- `/proc/self/maps` and `smaps` filtering
- hiding `LD_PRELOAD` and spoof-related environment variables
- blocking QQ auto-update host resolution via `getaddrinfo`
