#!/bin/sh
# Builds the targets TestEmulateEndToEnd runs (vuln, bare.elf) into a directory,
# using a throwaway Debian container for the cross compilers.
#
#   sh internal/sandbox/testdata/dynamic/build.sh /tmp/binny-dyn-targets
#   BINNY_DYNAMIC_TEST_DIR=/tmp/binny-dyn-targets go test ./internal/sandbox -run Emulate -v
set -eu
out=${1:?usage: build.sh <output dir>}
src=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)
docker run --rm -v "$src:/src:ro" -v "$out:/out" -w /tmp debian:bookworm-slim sh -euc '
  apt-get update -qq
  apt-get install -y -qq --no-install-recommends gcc-arm-linux-gnueabihf libc6-dev-armhf-cross gcc-arm-none-eabi >/dev/null
  arm-linux-gnueabihf-gcc -g -O0 -fno-stack-protector -o /out/vuln /src/vuln.c
  arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -g -c /src/data.c -o data.o
  arm-none-eabi-gcc -mcpu=cortex-m4 -mthumb -c /src/start.S -o start.o
  arm-none-eabi-ld -T /src/link.ld -o /out/bare.elf start.o data.o
  chmod a+r /out/vuln /out/bare.elf
'
echo "built $out/vuln and $out/bare.elf"
