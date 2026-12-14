# BINNY dynamic-analysis sandbox (DYNAMIC tier, opt-in via /dynamic).
#
# Unlike the extraction image next door, this one RUNS the sample — but only
# ever under an emulator with GDB attached, never natively:
#
#   qemu-user     one Linux ELF of any architecture (syscalls reach the
#                 container's kernel, so the container is the boundary)
#   qemu-system   a whole machine: kernels, bootloaders, full firmware images
#   Renode        bare-metal MCU firmware (Cortex-M, RISC-V, ...)
#
# It is launched with the same hardening as the static tier (--network none,
# non-root, --read-only, no capabilities, no-new-privileges, cpu/mem/pids
# limits), with the workspace mounted READ-ONLY apart from the one run
# directory — see internal/sandbox/dynamic.go.
#
# Build (the tag is the cache key — bump it in lockstep with
# sandbox.DynamicImage when this file changes):
#   docker build -t openbin/binny-dynamic:1 binny/sandbox/dynamic
FROM debian:bookworm-slim

ARG RENODE_VERSION=1.15.3
RUN apt-get update && apt-get install -y --no-install-recommends \
      qemu-user \
      qemu-system-arm \
      qemu-system-mips \
      qemu-system-ppc \
      qemu-system-misc \
      qemu-system-x86 \
      gdb-multiarch \
      binutils \
      file \
      python3 \
      libc6-armhf-cross \
      libc6-armel-cross \
      libc6-arm64-cross \
      libc6-mips-cross \
      libc6-mipsel-cross \
      libc6-riscv64-cross \
      curl \
      ca-certificates \
    && mkdir -p /opt/renode \
    && curl -fsSL "https://github.com/renode/renode/releases/download/v${RENODE_VERSION}/renode-${RENODE_VERSION}.linux-portable.tar.gz" \
      | tar -xz -C /opt/renode --strip-components=1 \
    && ln -s /opt/renode/renode /usr/local/bin/renode \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Renode keeps its config and history under $HOME; the rootfs is read-only at
# run time, so point it at the tmpfs.
ENV HOME=/tmp

WORKDIR /work
