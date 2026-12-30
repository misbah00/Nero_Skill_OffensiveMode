---
name: "Waydroid Android Dynamic Testing Bring-up"
description: "Use when bringing up or repairing a Waydroid/Lineage x86_64 Android container for dynamic analysis: adb authorization, am start, install/pull, screenshots, and root frida-server + Java hooking."
tags: ["waydroid","android","frida","adb","dynamic-analysis","reverse-engineering","hook"]
source: "auto"
created: "2026-12-29T13:07:05.742Z"
updated: "2026-12-29T13:07:05.742Z"
---
## When to use

Use when you need a working Android dynamic-analysis target on a Linux desktop via Waydroid (no physical device), and adb, frida-server, app launch, APK install/pull, or screenshots are failing. Covers the actual failure modes: root-owned session/DBus, missing Wayland env, `timeout` killing the container, adb `unauthorized`, frida crash `Boot classpath is empty`, and frida Java bridge nested-class errors.

## Prerequisites

- Waydroid installed, user-level adb installed (e.g. `pacman -S android-tools`), python3, and a Wayland session.
- frida-server binary matching target arch (x86_64 for Waydroid) and frida client on host.
- Your normal user UID/GID and the Wayland display name (`echo $WAYLAND_DISPLAY`, often `wayland-1`).
- `sudo` access for ownership fixes only; everything else runs as the user.

## Steps

### 1. Start the session as the normal user, detached from the terminal

Never wrap `waydroid session start` in `timeout` (it kills the container when it expires), and never run it as root (hwcomposer cannot open Wayland; `/run/user/UID/bus` ends up root-owned causing `DBus Error.NoReply`).

```sh
# fix ownership if a previous root run broke things
sudo chown -R "$USER":"$USER" /run/user/$(id -u)
mkdir -p /run/user/$(id -u) && chmod 700 /run/user/$(id -u)

XDG_RUNTIME_DIR=/run/user/$(id -u) \
WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-wayland-1} \
setsid nohup waydroid session start >/tmp/waydroid-session.log 2>&1 &
```

Persist this as `start-waydroid.sh` so the session survives shell exit.

### 2. Verify session and container state

```sh
waydroid status
# expect: Session RUNNING, Container RUNNING, Vendor type MAINLINE, IP address assigned
waydroid prop get ro.build.version.release   # e.g. 13
```

### 3. Authorize adb

If `adb devices` shows `unauthorized`:

```sh
adb connect <container-ip>:5555
# push your pubkey into the guest, then restart adbd inside it
waydroid shell -- sh -c 'mkdir -p /data/misc/adb && cat > /data/misc/adb/adb_keys'
# (feed ~/.android/adbkey.pub on stdin)
waydroid shell -- setprop ctl.restart adbd
adb devices   # expect: <ip>:5555  device  product:lineage_waydroid_x86_64
```

Sanity check shell:

```sh
adb shell 'id; getprop sys.boot_completed'   # uid=2000(shell), 1
```

### 4. Deploy and run frida-server as root

frida-server run as `shell` cannot attach to app processes; run as root but export the Android runtime env first, otherwise it crashes with `Boot classpath is empty` (a bare `VAR=value` without `export` does not propagate to the exec'd binary).

`frida-root.sh` (on device at `/data/local/tmp/`):

```sh
#!/system/bin/sh
export ANDROID_DATA=/data
export STANDALONE_SYSTEMSERVER_JARS=/apex/com.android.btservices/javalib/service-bluetooth.jar:/apex/com.android.os.statsd/javalib/service-statsd.jar:/apex/com.android.scheduling/javalib/service-scheduling.jar:/apex/com.android.tethering/javalib/service-connectivity.jar:/apex/com.android.uwb/javalib/service-uwb.jar:/apex/com.android.wifi/javalib/service-wifi.jar
exec /data/local/tmp/frida-server "$@"
```

```sh
adb push frida-root.sh /data/local/tmp/
adb shell 'su -c "chmod 755 /data/local/tmp/frida-root.sh"; setprop ctl.restart adbd'  # if su exists
# In Waydroid: adb root is NOT supported; use 'waydroid shell' as root instead
waydroid shell -- sh /data/local/tmp/frida-root.sh &
sleep 2; adb shell 'ps -A | grep frida-server'   # expect root process
```

Note: Waydroid has no `adb root` and no `su`, but `waydroid shell` already gives you a root shell — launch frida-server from there.

### 5. Verify frida attach and Java hook

```sh
# attach test (generic)
frida -U -f <package> --no-pause -q -e 'console.log("OK")'
# or attach to a running pid
frida -U -p <pid> -q -e 'console.log("ATTACH_OK arch="+Process.arch+" pid="+Process.id)'
```

Java hook script (`hook-test.js`):

```js
Java.perform(function () {
  console.log('HOOK_OK model=' + Java.androidModel +
              ' release=' + Java.androidVersion);
  var TV = Java.use('android.widget.TextView');
  TV.setText.implementation = function (t) {
    console.log('setText', t);
    this.setText(t);
  };
  console.log('HOOK_INSTALLED TextView.setText');
});
```

Run: `frida -U -p <pid> -l hook-test.js` and expect `HOOK_OK` + `HOOK_INSTALLED`.

### 6. App lifecycle smoke tests

```sh
adb shell pm list packages | wc -l         # sanity
adb shell am start -n com.android.deskclock/.DeskClock
adb shell dumpsys activity activities | grep topResumedActivity
adb shell screencap -p /sdcard/screen.png
adb pull /sdcard/screen.png ./screen.png
adb shell pm path com.android.deskclock     # get base.apk path
adb pull <base.apk path> ./app.apk
adb uninstall com.android.deskclock
adb install ./app.apk                        # expect "Success"
```

### 7. Screenshot sanity without PIL

If `view_image` is rate-limited and PIL isn't installed, check color diversity with pure stdlib:

```python
import zlib, struct
with open('screen.png','rb') as f: d=f.read()
print('size', len(d))   # or use `file screen.png` + `identify` if imagemagick exists
```
A real rendered UI has many distinct colors; a black/blank screen yields only a handful of RGB values. (Using `python3 -c` with `from PIL import Image` fails with `ModuleNotFoundError: No module named 'PIL'` on minimal installs — do not depend on it.)

### 8. Document and clean up

- Write findings to a `TOOLING-DYNAMIC.md`: stack, bring-up order, verified-vs-untested matrix.
- Save original configs (`waydroid.cfg`, `waydroid.prop`) before edits, and log each change with a revert command in `CHANGES.md`.
- Delete temp APKs and pulled artifacts after use; clean reinstall cycle confirms the stack.

## Verification

- `waydroid status` shows Session + Container RUNNING with an IP.
- `adb devices` shows `device` (not `unauthorized`) with product `lineage_waydroid_x86_64`.
- `adb shell id` → `uid=2000(shell)`; `getprop sys.boot_completed` → `1`.
- frida: attach prints `ATTACH_OK arch=x64 pid=<n>`; hook prints `HOOK_OK` and `HOOK_INSTALLED`.
- `am start` sets `topResumedActivity` to the app; screenshot has 100s+ of colors.
- `adb install` prints `Streaming Install` / `Success`.

## Pitfalls

- **Root-owned session**: starting `waydroid session start` with sudo makes hwcomposer fail (`wayland-0` not found) and leaves `/run/user/UID/bus` owned by root → `DBus Error.NoReply`. Run as user, `chown` the runtime dir back.
- **`timeout` wrapper**: `timeout 30 waydroid session start` kills the container when the timer ends. Use `setsid nohup ... &`.
- **Missing Wayland env**: must export `XDG_RUNTIME_DIR` and `WAYLAND_DISPLAY` in the launching shell, not rely on the desktop session.
- **`export` missing**: in the frida launch script, `VAR=value` without `export` is not inherited by the exec'd frida-server → `Boot classpath is empty`. Use `export` or prefix on the `exec` line.
- **frida-server as `shell` user**: attaches to nothing; must run as root. In Waydroid use `waydroid shell` (already root) — `adb root` reports `not available in Waydroid`, and `su` doesn't exist and `ro.debuggable=0`.
- **Java nested classes**: `Java.use('android.os.Build.VERSION.RELEASE')` or property chains fail with `TypeError: cannot read property 'RELEASE' of undefined`. Use `Java.androidVersion` / `Java.androidModel`, or `$` for nested class names (e.g. `Outer$Inner`).
- **PIL not installed**: screenshot checks via `PIL` fail on minimal hosts; fall back to `file`/`identify` or color-count heuristic.
- **view_image rate limit (HTTP 429)**: transient; retry or use the pixel heuristic rather than blocking on it.
- **Untested/negative caps on Waydroid x86_64**: no `adb root`/`su`, no native C hook without Gadget, spawn `-f` on ARM-only APKs unsupported (x86_64 image), container egress not verified.
