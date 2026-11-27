package net.datamancy.platform

/** One measured official archive runnable-header audit. Only exact reviewed image
 * destinations; ZIP member bytes/header and original execution bit are separately
 * checked during extraction. No prefix-wide chmod or arbitrary executable source. */
internal object QualificationClientExecutablePaths {
    val additional= setOf(
        "/opt/android-sdk/build-tools/36.0.0/aapt",
        "/opt/android-sdk/build-tools/36.0.0/aapt2",
        "/opt/android-sdk/build-tools/36.0.0/aidl",
        "/opt/android-sdk/build-tools/36.0.0/bcc_compat",
        "/opt/android-sdk/build-tools/36.0.0/d8",
        "/opt/android-sdk/build-tools/36.0.0/dexdump",
        "/opt/android-sdk/build-tools/36.0.0/lld",
        "/opt/android-sdk/build-tools/36.0.0/llvm-rs-cc",
        "/opt/android-sdk/build-tools/36.0.0/split-select",
        "/opt/android-sdk/build-tools/36.0.0/zipalign",
        "/opt/android-sdk/build-tools/36.0.0/lld-bin/lld",
        "/opt/android-sdk/emulator/qsn",
        "/opt/android-sdk/emulator/netsimd",
        "/opt/android-sdk/emulator/crashpad_handler",
        "/opt/android-sdk/emulator/nimble_bridge",
        "/opt/android-sdk/emulator/qemu-img",
        "/opt/android-sdk/emulator/emulator-check",
        "/opt/android-sdk/emulator/crashreport",
        "/opt/android-sdk/emulator/mksdcard",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-aarch64-headless",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-i386",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-armel-headless",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-x86_64-headless",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-aarch64",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-armel",
        "/opt/android-sdk/emulator/qemu/linux-x86_64/qemu-system-i386-headless",
        "/opt/android-sdk/emulator/lib64/qt/libexec/QtWebEngineProcess",
        "/opt/android-sdk/emulator/lib64/qt/lib/libQt6CoreAndroidEmu.so.6",
        "/opt/android-sdk/emulator/lib64/vulkan/glslangValidator",
        "/opt/android-sdk/emulator/bin64/e2fsck",
        "/opt/android-sdk/emulator/bin64/fsck.ext4",
        "/opt/android-sdk/emulator/bin64/tune2fs",
        "/opt/android-sdk/emulator/bin64/resize2fs",
        "/opt/android-sdk/emulator/bin64/mkfs.ext4",
        "/opt/android-sdk/platform-tools/etc1tool",
        "/opt/android-sdk/platform-tools/fastboot",
        "/opt/android-sdk/platform-tools/hprof-conv",
        "/opt/android-sdk/platform-tools/make_f2fs",
        "/opt/android-sdk/platform-tools/make_f2fs_casefold",
        "/opt/android-sdk/platform-tools/mke2fs",
        "/opt/android-sdk/platform-tools/sqlite3",
        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/xdg-mime",
        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome-wrapper",
        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/chrome_sandbox",
        "/mnt/media/p0-v3/cache/ms-playwright/chromium-1187/chrome-linux/xdg-settings"
    )
    /** This one vendor ZIP member has a real PT_INTERP program header but
     * archive UNIX mode 0644; an explicit first-party staged-copy exception,
     * not a change to acquired bytes or an inferred vendor endorsement. */
    const val vendorModeException="/opt/android-sdk/emulator/lib64/vulkan/glslangValidator"
}
