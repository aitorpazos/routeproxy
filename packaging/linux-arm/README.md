# Linux ARM release archives

Choose `RouteProxy-linux-arm64.tar.gz` for 64-bit AArch64 GNU/Linux or
`RouteProxy-linux-armv7.tar.gz` for 32-bit ARMv7 GNU/Linux with the hard-float
ABI (armhf). Match the installed userspace, not just the CPU. These binaries
require glibc; they are not Android or musl builds.

To reproduce both builds on an x86-64 Ubuntu 24.04 system with rustup,
run from the repository root:

```sh
sudo apt-get update
sudo apt-get install file qemu-user gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
  gcc-arm-linux-gnueabihf libc6-dev-armhf-cross
rustup toolchain install 1.96.0 --profile minimal --target aarch64-unknown-linux-gnu,armv7-unknown-linux-gnueabihf
bash packaging/linux-arm/build.sh arm64
bash packaging/linux-arm/build.sh armv7
```

Each build writes its archive to `dist/`, extracts it into a temporary directory,
compares the examples, systemd unit, documentation and notices with the source,
and runs `--version`, `check`, `explain` and `pac export` under QEMU with the
matching cross libc. To retest a trusted archive without rebuilding, run
`bash packaging/linux-arm/test.sh arm64` or `bash packaging/linux-arm/test.sh armv7`.
