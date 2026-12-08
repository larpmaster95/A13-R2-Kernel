@echo off
setlocal
cd /d "%~dp0"
where adb >nul 2>&1 || (echo Install Android platform-tools or add adb to PATH.& exit /b 1)
adb get-state | findstr /x device >nul || (echo Connect and authorize your phone first.& exit /b 1)
mkdir report 2>nul
(
 echo === Kernel ===
 adb shell uname -a
 adb shell getprop ro.product.vendor.model
 adb shell getprop ro.build.version.sdk
 adb shell getprop ro.vendor.build.version.sdk
 adb shell getprop ro.product.cpu.abilist
 adb shell getprop ro.boot.bootreason
 adb shell getprop sys.boot.reason.last
 adb shell getenforce
 echo === BPF ===
 adb shell getprop bpf.progs_loaded
 adb shell getprop init.svc.bpfloader
 adb shell getprop init.svc.netbpfload
 adb shell "zcat /proc/config.gz 2>/dev/null | grep -E 'BPF|CGROUP|NET_CLS_ACT|NET_SCH_INGRESS'"
 adb shell "ls -ld /sys/fs/bpf; grep -E 'bpf|cgroup' /proc/mounts"
 adb shell "ls -l /system/bin/bpfloader /system/bin/netbpfload /apex/com.android.tethering/bin/netbpfload /apex/com.android.tethering/bin/bpfloader 2>/dev/null"
) >report\baseline.txt 2>&1
adb logcat -b all -d | findstr /i "bpfloader netbpfload libbpf bpf.progs_loaded kernel_panic" >report\bpf-log.txt
adb push probe/a13-bpf-probe /data/local/tmp/a13-bpf-probe || exit /b 1
adb shell chmod 755 /data/local/tmp/a13-bpf-probe || exit /b 1
adb shell /data/local/tmp/a13-bpf-probe >report\probe-shell.txt 2>&1
 echo The normal shell may lack BPF access. Optional rooted probe (uses your existing Magisk permission).
choice /c YN /n /m "Run anonymous BPF tests as root? [Y/N] "
if errorlevel 2 goto clean
adb shell su -c /data/local/tmp/a13-bpf-probe >report\probe-root.txt 2>&1
:clean
adb shell rm -f /data/local/tmp/a13-bpf-probe
 echo Reports saved in report. Review for private information before sharing.
endlocal
