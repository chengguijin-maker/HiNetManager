//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	winCreateNoWindow  = 0x08000000
	winDetachedProcess = 0x00000008
	internetSettingsRK = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
)

func runHiddenCommand(timeout time.Duration, name string, args ...string) (string, int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNoWindow,
	}
	outBytes, err := cmd.CombinedOutput()
	out := strings.TrimSpace(string(outBytes))
	if err == nil {
		return out, 0, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return out, exitErr.ExitCode(), err
	}
	return out, -1, err
}

func isWinProcessAdmin() bool {
	_, code, err := runHiddenCommand(3*time.Second, "net.exe", "session")
	return err == nil && code == 0
}

func isKernelProcessRunning() bool {
	out, code, err := runHiddenCommand(4*time.Second, "tasklist.exe", "/FI", "IMAGENAME eq HiNetManager.exe", "/NH", "/FO", "CSV")
	if err != nil || code != 0 {
		return false
	}
	return strings.Contains(strings.ToLower(out), `"hinetmanager.exe"`)
}

func isKernelPidRunning(pid int) bool {
	if pid <= 0 {
		return false
	}
	out, code, err := runHiddenCommand(4*time.Second, "powershell.exe", "-NoProfile", "-InputFormat", "None", "-Command", buildVerifyKernelPidPSCommand(pid))
	if err != nil || code != 0 {
		return false
	}
	return parseSinglePositivePid(out) == pid
}

func findSandboxKernelPid(controlPort int, workDir string) int {
	// 1. 优先按 29090 监听端口精准定位且校验进程名为 HiNetManager
	out, code, err := runHiddenCommand(5*time.Second, "powershell.exe", "-NoProfile", "-InputFormat", "None", "-Command", buildSandboxKernelPidPSCommand(controlPort))
	if err == nil && code == 0 {
		if pid := parseSinglePositivePid(out); pid > 0 {
			return pid
		}
	}
	// 2. 端口未监听时，仅校验沙箱 HiNetManager.pid 中记录的 PID 是否仍为 HiNetManager
	if workDir != "" {
		pidFile := filepath.Join(workDir, "HiNetManager.pid")
		if raw, rErr := os.ReadFile(pidFile); rErr == nil {
			if pid := parseSinglePositivePid(string(raw)); pid > 0 && isKernelPidRunning(pid) {
				return pid
			}
		}
	}
	return 0
}

func killHiNetKernelProcess(ep KernelEndpoint, paths RescuePaths) (bool, error) {
	if ep.Sandbox {
		pid := findSandboxKernelPid(ep.ControlPort, paths.WorkDir)
		args, ok := buildTaskkillArgs(true, pid)
		if !ok {
			return false, nil
		}
		_, code, _ := runHiddenCommand(6*time.Second, "taskkill.exe", args...)
		if code == 0 || !isKernelPidRunning(pid) {
			return true, nil
		}
		if err := shellExecuteRunAs("taskkill.exe", strings.Join(args, " "), ""); err != nil {
			return false, fmt.Errorf("无法终止沙箱 HiNetManager.exe (PID=%d): %w", pid, err)
		}
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if !isKernelPidRunning(pid) {
				return true, nil
			}
			time.Sleep(250 * time.Millisecond)
		}
		if !isKernelPidRunning(pid) {
			return true, nil
		}
		return false, fmt.Errorf("沙箱 HiNetManager.exe (PID=%d) 仍在运行", pid)
	}

	if !isKernelProcessRunning() {
		return false, nil
	}
	pid := findSandboxKernelPid(ep.ControlPort, paths.WorkDir)
	args, ok := buildTaskkillArgs(false, pid)
	if !ok {
		return false, fmt.Errorf("无法定位正式 HiNetManager 核心 PID，已拒绝按进程名批量终止；请检查 19090 控制端口或 pid 文件后重试")
	}
	_, code, _ := runHiddenCommand(6*time.Second, "taskkill.exe", args...)
	if code == 0 || !isKernelProcessRunning() {
		return true, nil
	}

	// 常规 taskkill 权限不足（例如核心以管理员权限运行 TUN），尝试 UAC 提权终止。
	if err := shellExecuteRunAs("taskkill.exe", strings.Join(args, " "), ""); err != nil {
		return false, fmt.Errorf("无法终止残留 HiNetManager.exe（提权失败或已取消）: %w", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if !isKernelProcessRunning() {
			return true, nil
		}
		time.Sleep(250 * time.Millisecond)
	}
	if !isKernelProcessRunning() {
		return true, nil
	}
	return false, fmt.Errorf("残留 HiNetManager.exe 仍在运行，请使用管理员权限或 rescue.cmd 处理")
}

func querySysProxyWindows(sysProxyExe string) SysProxyStatus {
	if sysProxyExe != "" {
		if _, err := os.Stat(sysProxyExe); err == nil {
			// 优先按仓库内置 getlantern/sysproxy-cmd 的 show 子命令查询
			out, code, _ := runHiddenCommand(4*time.Second, sysProxyExe, "show")
			if st := parseSysProxyShowOutput(out, code); st.Supported {
				return st
			}
			// 兼容支持 query 子命令的其他 sysproxy.exe 实现
			out, code, _ = runHiddenCommand(4*time.Second, sysProxyExe, "query")
			if st := parseSysProxyQueryOutput(out, code); st.Supported {
				return st
			}
		}
	}
	// 零依赖回退读取 Windows WinINet 注册表项
	out, code, _ := runHiddenCommand(4*time.Second, "reg.exe", "query", internetSettingsRK)
	return parseRegProxyQueryOutput(out, code)
}

func disableSysProxyWindows(sysProxyExe, expectedHostPort string) error {
	if _, err := os.Stat(sysProxyExe); err != nil {
		return fmt.Errorf("未找到 sysproxy.exe: %s", sysProxyExe)
	}
	var lastErr error
	for _, args := range buildSysProxyOffArgs(expectedHostPort) {
		out, code, err := runHiddenCommand(5*time.Second, sysProxyExe, args...)
		if err == nil && code == 0 {
			return nil
		}
		lastErr = fmt.Errorf("sysproxy %s 失败 (code=%d): %s", strings.Join(args, " "), code, out)
		if !isUsageOrUnsupportedOutput(out) {
			break
		}
	}
	return lastErr
}

func findNodeExePath() string {
	if p, err := exec.LookPath("node.exe"); err == nil && p != "" {
		return p
	}
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles"), "nodejs", "node.exe"),
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "nodejs", "node.exe"),
		filepath.Join(os.Getenv("LOCALAPPDATA"), "Programs", "nodejs", "node.exe"),
		`C:\Program Files\nodejs\node.exe`,
	}
	for _, p := range candidates {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	return ""
}

func runRescueRestore(exePath, hubUrl string) (string, bool) {
	paths := resolveRescuePaths(exePath, hubUrl, os.Getenv)
	ep := deriveKernelEndpoint(hubUrl)

	if _, err := os.Stat(paths.KernelExe); err != nil {
		return fmt.Sprintf("应急恢复中止：未找到核心程序 %s", paths.KernelExe), false
	}

	cfgStat, err := os.Stat(paths.LastKnownGoodConfig)
	if err != nil || cfgStat.IsDir() || cfgStat.Size() == 0 {
		return fmt.Sprintf("应急恢复中止：缺少上次正常配置 %s（未改动现状）", paths.LastKnownGoodConfig), false
	}
	cfgBytes, err := os.ReadFile(paths.LastKnownGoodConfig)
	if err != nil {
		return fmt.Sprintf("应急恢复中止：无法读取上次正常配置: %v", err), false
	}

	_ = os.MkdirAll(paths.WorkDir, 0o755)
	safePaths := buildRescueSafePaths(paths)
	launchArgs := buildKernelLaunchArgs(paths)

	// 先对 last-known-good 配置执行 -t 离线校验，校验失败绝不停止现役核心
	testCmd := exec.Command(paths.KernelExe, append([]string{"-t"}, launchArgs...)...)
	testCmd.Dir = paths.WorkDir
	testCmd.Env = append(os.Environ(), "SAFE_PATHS="+safePaths)
	testCmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: winCreateNoWindow,
	}
	if outBytes, testErr := testCmd.CombinedOutput(); testErr != nil {
		detail := strings.TrimSpace(string(outBytes))
		if len(detail) > 140 {
			detail = detail[:140]
		}
		return fmt.Sprintf("应急恢复中止：上次正常配置校验失败（未停止现役核心）：%s", detail), false
	}

	if _, killErr := killHiNetKernelProcess(ep, paths); killErr != nil {
		return fmt.Sprintf("应急恢复失败：%v", killErr), false
	}

	needsElev := configNeedsElevation(string(cfgBytes), ep.Sandbox) && !isWinProcessAdmin()

	if needsElev {
		psScript := buildElevatedKernelPSCommand(paths.KernelExe, launchArgs, safePaths)
		encoded := encodePSCommandUTF16LE(psScript)
		psParams := "-NoProfile -InputFormat None -WindowStyle Hidden -EncodedCommand " + encoded
		if err := shellExecuteRunAs("powershell.exe", psParams, paths.WorkDir); err != nil {
			return fmt.Sprintf("应急恢复失败：提权拉起核心被取消或失败 (%v)", err), false
		}
	} else {
		cmd := exec.Command(paths.KernelExe, launchArgs...)
		cmd.Dir = paths.WorkDir
		cmd.Env = append(os.Environ(), "SAFE_PATHS="+safePaths)
		cmd.SysProcAttr = &syscall.SysProcAttr{
			HideWindow:    true,
			CreationFlags: winCreateNoWindow | winDetachedProcess,
		}
		if err := cmd.Start(); err != nil {
			return fmt.Sprintf("应急恢复失败：拉起核心失败 (%v)", err), false
		}
		if cmd.Process != nil {
			_ = cmd.Process.Release()
		}
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if probeKernelVersion(ep.VersionURL, 1500*time.Millisecond) {
			return "已按上次正常配置离线拉起核心，网络恢复正常", true
		}
		time.Sleep(400 * time.Millisecond)
	}
	return "已尝试按上次正常配置拉起核心，但 8 秒内控制端口尚未就绪，请稍候刷新状态", false
}

func runRescueNativeNetwork(exePath, hubUrl string) (string, bool) {
	paths := resolveRescuePaths(exePath, hubUrl, os.Getenv)
	ep := deriveKernelEndpoint(hubUrl)

	proxyStatus := querySysProxyWindows(paths.SysProxyExe)
	shouldOff, proxyNote := shouldDisableSysProxy(proxyStatus, ep.MixedProxyHostPort)
	proxySummary := proxyNote
	proxyFailed := false

	if shouldOff {
		if err := disableSysProxyWindows(paths.SysProxyExe, ep.MixedProxyHostPort); err != nil {
			proxyFailed = true
			proxySummary = fmt.Sprintf("关闭系统代理失败 (%v)", err)
		} else {
			proxySummary = fmt.Sprintf("已关闭系统代理 (%s)", ep.MixedProxyHostPort)
		}
	}

	killed, killErr := killHiNetKernelProcess(ep, paths)
	if killErr != nil {
		return fmt.Sprintf("%s；但停止核心失败：%v", proxySummary, killErr), false
	}
	kernelSummary := "核心未运行"
	if killed {
		kernelSummary = "已终止 HiNetManager.exe 并释放 TUN"
	}

	if proxyFailed {
		return fmt.Sprintf("%s；%s", proxySummary, kernelSummary), false
	}
	return fmt.Sprintf("已退回 Windows 原生网络（%s；%s）", proxySummary, kernelSummary), true
}

func runRescueRestartHub(exePath, hubUrl string) (string, bool) {
	paths := resolveRescuePaths(exePath, hubUrl, os.Getenv)
	if _, err := os.Stat(paths.CtlScript); err != nil {
		return fmt.Sprintf("重启管理界面失败：未找到 %s", paths.CtlScript), false
	}
	nodeExe := findNodeExePath()
	if nodeExe == "" {
		return "重启管理界面失败：未找到 node.exe", false
	}

	args := buildHubRestartArgs(paths.CtlScript, paths.Sandbox)
	out, code, err := runHiddenCommand(20*time.Second, nodeExe, args...)
	if err != nil || code != 0 {
		detail := out
		if len(detail) > 160 {
			detail = detail[:160]
		}
		return fmt.Sprintf("重启管理界面失败 (exit=%d): %s", code, detail), false
	}

	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if _, ovErr := fetchOverview(hubUrl); ovErr == nil {
			return "管理界面已重启就绪（未影响网络核心）", true
		}
		time.Sleep(400 * time.Millisecond)
	}
	return "已执行仅重启管理界面（不动核心），请稍候刷新状态", true
}
