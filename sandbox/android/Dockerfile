# BINNY Android sandbox (DYNAMIC tier, opt-in via /dynamic android).
#
# Runs an APK inside a real Android guest — the Android Emulator, a KVM
# virtual machine — with Frida attached:
#
#   Android Emulator   Android 11 (API 30) x86_64, Google APIs build: rootable
#                      (adb root), and it translates ARM code, so APKs that
#                      ship only arm64-v8a / armeabi-v7a libraries still run
#   frida-server       pushed into the guest at the start of every run
#   frida (Python)     drives it from the container: spawn, load the script,
#                      collect its messages
#
# It is launched with the same hardening as the other tiers (--network none,
# non-root, --read-only, no capabilities, no-new-privileges), plus /dev/kvm —
# see internal/sandbox/android.go. Every run boots a fresh guest and throws it
# away.
#
# LICENSING: this image contains the Android SDK emulator and a Google system
# image. Building it accepts the Android SDK licences on your behalf (the
# `sdkmanager --licenses` line below — read them at
# https://developer.android.com/studio/terms), and those terms do not allow
# redistributing the result. Build it locally; do not push it to a registry.
#
# Build (the tag is the cache key — bump it in lockstep with
# sandbox.AndroidImage when this file changes):
#   docker build -t openbin/binny-android:1 binny/sandbox/android
FROM debian:bookworm-slim

ARG ANDROID_API=30
ARG ANDROID_TAG=google_apis
ARG CMDLINE_TOOLS=11076708
# frida (Python) and frida-server must be the same version. 16.x keeps the
# Java bridge built into every script; 17 needs scripts compiled with it.
ARG FRIDA_VERSION=16.7.19

ENV ANDROID_SDK_ROOT=/opt/android \
    ANDROID_HOME=/opt/android \
    PATH=/opt/android/platform-tools:/opt/android/emulator:/opt/android/cmdline-tools/latest/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

RUN apt-get update && apt-get install -y --no-install-recommends \
      openjdk-17-jre-headless \
      python3 \
      python3-pip \
      unzip \
      xz-utils \
      curl \
      ca-certificates \
      file \
      procps \
      libc6 libstdc++6 libgcc-s1 zlib1g \
      libpulse0 libnss3 libnspr4 libdbus-1-3 libfontconfig1 libfreetype6 \
      libx11-6 libx11-xcb1 libxcb1 libxext6 libxrender1 libxi6 libxfixes3 libxdamage1 \
      libxcomposite1 libxcursor1 libxtst6 libxkbfile1 libxcb-cursor0 libgl1 libdrm2 \
      libasound2 libbsd0 libtinfo6 \
    && mkdir -p /opt/android/cmdline-tools /opt/frida /opt/avd \
    && curl -fsSL -o /tmp/clt.zip "https://dl.google.com/android/repository/commandlinetools-linux-${CMDLINE_TOOLS}_latest.zip" \
    && unzip -q /tmp/clt.zip -d /opt/android/cmdline-tools \
    && mv /opt/android/cmdline-tools/cmdline-tools /opt/android/cmdline-tools/latest \
    && rm /tmp/clt.zip \
    && yes | sdkmanager --licenses > /dev/null \
    && sdkmanager --install "platform-tools" "emulator" "system-images;android-${ANDROID_API};${ANDROID_TAG};x86_64" > /dev/null \
    && echo no | ANDROID_AVD_HOME=/opt/avd avdmanager create avd -n binny \
         -k "system-images;android-${ANDROID_API};${ANDROID_TAG};x86_64" -d pixel_4 \
    && pip3 install --no-cache-dir --break-system-packages "frida==${FRIDA_VERSION}" \
    && curl -fsSL "https://github.com/frida/frida/releases/download/${FRIDA_VERSION}/frida-server-${FRIDA_VERSION}-android-x86_64.xz" \
       | unxz > /opt/frida/frida-server \
    && chmod 0755 /opt/frida/frida-server \
    && echo "${FRIDA_VERSION}" > /opt/frida/VERSION \
    && chmod -R a+rX /opt/android /opt/avd /opt/frida \
    && apt-get purge -y curl unzip xz-utils python3-pip \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* /root/.android /tmp/*

# The guest's disks are written under /avd: an anonymous volume at run time
# (the rootfs is read-only), which takes this directory's open permissions so
# whatever uid the container runs as can use it.
RUN mkdir -p /avd && chmod 1777 /avd

WORKDIR /work
