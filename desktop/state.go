package main

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

const (
	defaultHubURL        = "http://127.0.0.1:19091/"
	kernelProbeTimeout   = 2 * time.Second
	tipHubOffline        = "HiNetManager (核心正常 | 管理界面离线)"
	tipKernelOffline     = "HiNetManager (核心离线 - 可右键应急恢复)"
	defaultTakeoverMode  = "tun"
	defaultProfileMode   = "company_direct"
	defaultMixedHost     = "127.0.0.1"
	defaultMixedPort     = "17890"
	sandboxMixedPort     = "27890"
	defaultKernelBaseURL = "http://127.0.0.1:19090"
	sandboxKernelBaseURL = "http://127.0.0.1:29090"
)

type TrayHealthState string

const (
	TrayStateHealthy       TrayHealthState = "healthy"
	TrayStateHubOffline    TrayHealthState = "hub_offline"
	TrayStateKernelOffline TrayHealthState = "kernel_offline"
)

type KernelEndpoint struct {
	Sandbox            bool
	ControlPort        int
	KernelBaseURL      string
	VersionURL         string
	ZashboardURL       string
	MixedProxyHost     string
	MixedProxyPort     string
	MixedProxyHostPort string
}

type TraySnapshot struct {
	HubReachable    bool
	KernelReachable bool
	Sandbox         bool
	TakeoverMode    string
	ProfileMode     string
}

type TrayVisual struct {
	State    TrayHealthState
	ColorKey string
	Tooltip  string
}

type RescuePaths struct {
	Sandbox             bool
	BinDir              string
	AppHome             string
	RepoRoot            string
	KernelExe           string
	SysProxyExe         string
	BundledNodeExe      string
	CtlScript           string
	DataDir             string
	AppCacheDir         string
	RuntimeDir          string
	TmpAppDir           string
	WorkDir             string
	LastKnownGoodDir    string
	LastKnownGoodConfig string
	UserDataDir         string
}

type SysProxyStatus struct {
	Supported bool
	Enabled   bool
	Server    string
	Source    string
}

func normalizeHubUrl(raw string) string {
	u := strings.TrimSpace(raw)
	if u == "" {
		u = defaultHubURL
	}
	if !strings.HasSuffix(u, "/") {
		u += "/"
	}
	return u
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:4])
}

func isSandboxHubURL(hubUrl string) bool {
	u, err := url.Parse(normalizeHubUrl(hubUrl))
	if err == nil && u.Port() != "" {
		return u.Port() == "29091"
	}
	return strings.Contains(hubUrl, ":29091")
}

func deriveKernelEndpoint(hubUrl string) KernelEndpoint {
	if isSandboxHubURL(hubUrl) {
		return KernelEndpoint{
			Sandbox:            true,
			ControlPort:        29090,
			KernelBaseURL:      sandboxKernelBaseURL,
			VersionURL:         sandboxKernelBaseURL + "/version",
			ZashboardURL:       sandboxKernelBaseURL + "/ui/",
			MixedProxyHost:     defaultMixedHost,
			MixedProxyPort:     sandboxMixedPort,
			MixedProxyHostPort: defaultMixedHost + ":" + sandboxMixedPort,
		}
	}
	return KernelEndpoint{
		Sandbox:            false,
		ControlPort:        19090,
		KernelBaseURL:      defaultKernelBaseURL,
		VersionURL:         defaultKernelBaseURL + "/version",
		ZashboardURL:       defaultKernelBaseURL + "/ui/",
		MixedProxyHost:     defaultMixedHost,
		MixedProxyPort:     defaultMixedPort,
		MixedProxyHostPort: defaultMixedHost + ":" + defaultMixedPort,
	}
}

func evaluateTrayVisual(snap TraySnapshot) TrayVisual {
	if !snap.KernelReachable {
		return TrayVisual{
			State:    TrayStateKernelOffline,
			ColorKey: "offline",
			Tooltip:  tipKernelOffline,
		}
	}
	if !snap.HubReachable {
		return TrayVisual{
			State:    TrayStateHubOffline,
			ColorKey: "amber",
			Tooltip:  tipHubOffline,
		}
	}

	tMode := strings.TrimSpace(snap.TakeoverMode)
	if tMode == "" {
		tMode = defaultTakeoverMode
	}
	pMode := strings.TrimSpace(snap.ProfileMode)
	if pMode == "" {
		pMode = defaultProfileMode
	}

	colorKey := "green"
	if snap.Sandbox || tMode == "port_only" {
		colorKey = "amber"
	} else if tMode == "system_proxy" {
		colorKey = "blue"
	}

	tip := fmt.Sprintf("HiNetManager (%s | %s)", tMode, pMode)
	if snap.Sandbox {
		tip = fmt.Sprintf("HiNetManager 沙箱 (%s)", pMode)
	}
	return TrayVisual{
		State:    TrayStateHealthy,
		ColorKey: colorKey,
		Tooltip:  tip,
	}
}

func probeKernelVersion(versionURL string, timeout time.Duration) bool {
	if strings.TrimSpace(versionURL) == "" {
		return false
	}
	if timeout <= 0 {
		timeout = kernelProbeTimeout
	}
	client := &http.Client{Timeout: timeout}
	resp, err := client.Get(versionURL)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func isWindowsStylePath(p string) bool {
	if strings.Contains(p, `\`) {
		return true
	}
	return len(p) >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':'
}

func splitDirCompat(p string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(p), `/\`)
	if trimmed == "" {
		return ""
	}
	if isWindowsStylePath(trimmed) {
		norm := strings.ReplaceAll(trimmed, `/`, `\`)
		idx := strings.LastIndex(norm, `\`)
		if idx < 0 {
			return ""
		}
		if idx == 2 && norm[1] == ':' {
			return norm[:3]
		}
		return norm[:idx]
	}
	return path.Dir(trimmed)
}

func joinPathCompat(base string, elems ...string) string {
	useWin := isWindowsStylePath(base)
	if !useWin {
		for _, e := range elems {
			if isWindowsStylePath(e) {
				useWin = true
				break
			}
		}
	}
	if useWin {
		parts := []string{strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(base), `/`, `\`), `\`)}
		for _, e := range elems {
			c := strings.Trim(strings.ReplaceAll(strings.TrimSpace(e), `/`, `\`), `\`)
			if c != "" {
				parts = append(parts, c)
			}
		}
		return strings.Join(parts, `\`)
	}
	all := append([]string{base}, elems...)
	return filepath.Join(all...)
}

func baseNameCompat(p string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(p), `/\`)
	if trimmed == "" {
		return ""
	}
	norm := strings.ReplaceAll(trimmed, `/`, `\`)
	idx := strings.LastIndex(norm, `\`)
	if idx < 0 {
		return norm
	}
	return norm[idx+1:]
}

func resolveAppHome(exePath string) string {
	binDir := splitDirCompat(exePath)
	if strings.EqualFold(baseNameCompat(binDir), "bin") {
		if parent := splitDirCompat(binDir); parent != "" {
			return parent
		}
	}
	return binDir
}

func resolvePortableDataDir(exePath string, getenv func(string) string) string {
	if getenv != nil {
		if custom := strings.TrimSpace(getenv("HINET_DATA_DIR")); custom != "" {
			return custom
		}
	}
	appHome := resolveAppHome(exePath)
	if appHome == "" {
		return "data"
	}
	return joinPathCompat(appHome, "data")
}

func resolveUserDataDir(exePath, hubUrl string, getenv func(string) string) string {
	dataDir := resolvePortableDataDir(exePath, getenv)
	if isSandboxHubURL(hubUrl) {
		return joinPathCompat(dataDir, "dev-sandbox", "desktop-webview")
	}
	return joinPathCompat(dataDir, "desktop-webview")
}

func resolveRescuePaths(exePath, hubUrl string, getenv func(string) string) RescuePaths {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	sandbox := isSandboxHubURL(hubUrl)
	binDir := splitDirCompat(exePath)
	appHome := resolveAppHome(exePath)
	dataDir := resolvePortableDataDir(exePath, getenv)
	runtimeDir := joinPathCompat(dataDir, "runtime")

	workDir := dataDir
	if sandbox {
		workDir = joinPathCompat(dataDir, "dev-sandbox")
	}
	lkgDir := joinPathCompat(workDir, "last-known-good")

	return RescuePaths{
		Sandbox:             sandbox,
		BinDir:              binDir,
		AppHome:             appHome,
		RepoRoot:            appHome,
		KernelExe:           joinPathCompat(binDir, "HiNetManager.exe"),
		SysProxyExe:         joinPathCompat(binDir, "sysproxy.exe"),
		BundledNodeExe:      joinPathCompat(binDir, "node.exe"),
		CtlScript:           joinPathCompat(appHome, "hinet", "hinet-ctl.mjs"),
		DataDir:             dataDir,
		AppCacheDir:         dataDir,
		RuntimeDir:          runtimeDir,
		TmpAppDir:           runtimeDir,
		WorkDir:             workDir,
		LastKnownGoodDir:    lkgDir,
		LastKnownGoodConfig: joinPathCompat(lkgDir, "runtime-config.yaml"),
		UserDataDir:         resolveUserDataDir(exePath, hubUrl, getenv),
	}
}

func buildRescueSafePaths(paths RescuePaths) string {
	candidates := []string{
		paths.WorkDir,
		paths.LastKnownGoodDir,
		paths.AppCacheDir,
		joinPathCompat(paths.AppCacheDir, "ui"),
		joinPathCompat(paths.AppCacheDir, "rules"),
		joinPathCompat(paths.AppCacheDir, "providers"),
		paths.TmpAppDir,
	}
	if paths.Sandbox {
		candidates = append(candidates, joinPathCompat(paths.WorkDir, "providers"))
	}

	seen := make(map[string]struct{}, len(candidates))
	out := make([]string, 0, len(candidates))
	for _, c := range candidates {
		v := strings.TrimSpace(c)
		if v == "" {
			continue
		}
		key := strings.ToLower(v)
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, v)
	}
	return strings.Join(out, ";")
}

func buildKernelLaunchArgs(paths RescuePaths) []string {
	return []string{"-d", paths.WorkDir, "-f", paths.LastKnownGoodConfig}
}

func buildHubRestartArgs(ctlScript string, sandbox bool) []string {
	if sandbox {
		return []string{ctlScript, "hub-restart", "--sandbox"}
	}
	return []string{ctlScript, "hub-restart"}
}

func selectNodeExePath(bundledNode string, fileExists func(string) bool, lookPath func(string) (string, error), fallbacks []string) string {
	if b := strings.TrimSpace(bundledNode); b != "" && fileExists != nil && fileExists(b) {
		return b
	}
	if lookPath != nil {
		if p, err := lookPath("node.exe"); err == nil && strings.TrimSpace(p) != "" {
			return strings.TrimSpace(p)
		}
	}
	if fileExists != nil {
		for _, p := range fallbacks {
			if c := strings.TrimSpace(p); c != "" && fileExists(c) {
				return c
			}
		}
	}
	return ""
}

func buildSandboxKernelPidPSCommand(controlPort int) string {
	return fmt.Sprintf(
		"$p=(Get-NetTCPConnection -LocalPort %d -State Listen -EA SilentlyContinue|Select-Object -First 1 -ExpandProperty OwningProcess); "+
			"if($p){$proc=Get-Process -Id $p -EA SilentlyContinue; if($proc -and $proc.ProcessName -ieq 'HiNetManager'){Write-Output $p}}",
		controlPort,
	)
}

func buildVerifyKernelPidPSCommand(pid int) string {
	return fmt.Sprintf(
		"$proc=Get-Process -Id %d -EA SilentlyContinue; if($proc -and $proc.ProcessName -ieq 'HiNetManager'){Write-Output %d}",
		pid, pid,
	)
}

func parseSinglePositivePid(raw string) int {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(raw), "\r\n", "\n"), "\n")
	for _, l := range lines {
		s := strings.TrimSpace(l)
		if s == "" {
			continue
		}
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return n
		}
	}
	return 0
}

// buildTaskkillArgs 构造终止核心进程的 taskkill 参数。
// 沙箱模式严禁使用 /IM 全杀，仅在精确命中沙箱 PID 时返回 /PID <pid> /F。
func buildTaskkillArgs(sandbox bool, pid int) ([]string, bool) {
	if sandbox {
		if pid <= 0 {
			return nil, false
		}
		return []string{"/PID", strconv.Itoa(pid), "/F"}, true
	}
	return []string{"/IM", "HiNetManager.exe", "/F"}, true
}

// configNeedsElevation 检查 runtime-config.yaml 顶层 tun 块是否开启 enable: true。
// 沙箱模式固定禁 TUN，不需要管理员提权。
func configNeedsElevation(yamlContent string, sandbox bool) bool {
	if sandbox {
		return false
	}
	inTunSection := false
	lines := strings.Split(strings.ReplaceAll(yamlContent, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := rawLine
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		if indent == 0 {
			inTunSection = trimmed == "tun:" || strings.HasPrefix(trimmed, "tun:")
			continue
		}
		if !inTunSection {
			continue
		}
		if strings.HasPrefix(trimmed, "enable:") {
			val := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(trimmed, "enable:")))
			val = strings.Trim(val, `"'`)
			return val == "true" || val == "yes" || val == "1"
		}
	}
	return false
}

func psSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func buildElevatedKernelPSCommand(kernelExe string, args []string, safePaths string) string {
	quotedArgs := make([]string, 0, len(args))
	for _, a := range args {
		quotedArgs = append(quotedArgs, psSingleQuote(a))
	}
	return fmt.Sprintf(
		"$env:SAFE_PATHS=%s; Start-Process -FilePath %s -ArgumentList @(%s) -WindowStyle Hidden",
		psSingleQuote(safePaths),
		psSingleQuote(kernelExe),
		strings.Join(quotedArgs, ","),
	)
}

func encodePSCommandUTF16LE(script string) string {
	u16 := utf16.Encode([]rune(script))
	buf := make([]byte, len(u16)*2)
	for i, v := range u16 {
		buf[i*2] = byte(v)
		buf[i*2+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func isUsageOrUnsupportedOutput(output string) bool {
	lower := strings.ToLower(output)
	return strings.Contains(lower, "usage:") || strings.Contains(lower, "unknown command") || strings.Contains(lower, "invalid option")
}

// parseSysProxyShowOutput 解析 getlantern/sysproxy-cmd `sysproxy.exe show` 输出。
// 开启时打印代理地址（如 `127.0.0.1:17890`），关闭时输出为空。
func parseSysProxyShowOutput(output string, exitCode int) SysProxyStatus {
	trimmed := strings.TrimSpace(output)
	if exitCode != 0 || isUsageOrUnsupportedOutput(trimmed) {
		return SysProxyStatus{Supported: false, Source: "sysproxy-show"}
	}
	if trimmed == "" {
		return SysProxyStatus{Supported: true, Enabled: false, Source: "sysproxy-show"}
	}
	firstLine := strings.TrimSpace(strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")[0])
	if firstLine == "" || strings.EqualFold(firstLine, "none") || strings.EqualFold(firstLine, "off") || strings.EqualFold(firstLine, "disabled") {
		return SysProxyStatus{Supported: true, Enabled: false, Source: "sysproxy-show"}
	}
	return SysProxyStatus{
		Supported: true,
		Enabled:   true,
		Server:    firstLine,
		Source:    "sysproxy-show",
	}
}

// parseSysProxyQueryOutput 解析 `sysproxy.exe query` 输出（兼容 shadowsocks/clash-sysproxy 位掩码格式与键值格式）。
func parseSysProxyQueryOutput(output string, exitCode int) SysProxyStatus {
	trimmed := strings.TrimSpace(output)
	if exitCode != 0 || isUsageOrUnsupportedOutput(trimmed) {
		return SysProxyStatus{Supported: false, Source: "sysproxy-query"}
	}
	if trimmed == "" {
		return SysProxyStatus{Supported: true, Enabled: false, Source: "sysproxy-query"}
	}

	// 若意外包含注册表格式，直接复用注册表解析器
	if strings.Contains(trimmed, "ProxyEnable") {
		st := parseRegProxyQueryOutput(trimmed, exitCode)
		st.Source = "sysproxy-query"
		return st
	}

	rawLines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	lines := make([]string, 0, len(rawLines))
	for _, l := range rawLines {
		lines = append(lines, strings.TrimSpace(l))
	}

	// 兼容 shadowsocks sysproxy query 格式：
	// line 0: flags (WinINet INTERNET_PER_CONN_FLAGS，bit 0x2 = PROXY_TYPE_PROXY)
	// line 1: server (如 127.0.0.1:17890)
	if flags, err := strconv.Atoi(lines[0]); err == nil {
		enabled := (flags & 0x2) != 0
		server := ""
		if len(lines) > 1 {
			server = lines[1]
		}
		if !enabled || server == "" {
			return SysProxyStatus{Supported: true, Enabled: false, Server: server, Source: "sysproxy-query"}
		}
		return SysProxyStatus{Supported: true, Enabled: true, Server: server, Source: "sysproxy-query"}
	}

	// 兼容键值对输出（如 "Enable: true\nServer: 127.0.0.1:17890"）
	var hasEnableKey bool
	var enabledVal bool
	var serverVal string
	for _, l := range lines {
		lower := strings.ToLower(l)
		if strings.HasPrefix(lower, "enable:") || strings.HasPrefix(lower, "enabled:") {
			hasEnableKey = true
			v := strings.TrimSpace(l[strings.Index(l, ":")+1:])
			enabledVal = strings.EqualFold(v, "true") || v == "1" || strings.EqualFold(v, "on") || strings.EqualFold(v, "yes")
		} else if strings.HasPrefix(lower, "server:") || strings.HasPrefix(lower, "proxyserver:") {
			serverVal = strings.TrimSpace(l[strings.Index(l, ":")+1:])
		}
	}
	if hasEnableKey {
		return SysProxyStatus{
			Supported: true,
			Enabled:   enabledVal && serverVal != "",
			Server:    serverVal,
			Source:    "sysproxy-query",
		}
	}

	// 单行 host:port 输出
	if strings.Contains(lines[0], ":") && !strings.ContainsAny(lines[0], " \t") {
		return SysProxyStatus{Supported: true, Enabled: true, Server: lines[0], Source: "sysproxy-query"}
	}
	return SysProxyStatus{Supported: false, Source: "sysproxy-query"}
}

// parseRegProxyQueryOutput 解析 `reg.exe query "HKCU\...\Internet Settings"` 输出。
func parseRegProxyQueryOutput(output string, exitCode int) SysProxyStatus {
	if exitCode != 0 {
		return SysProxyStatus{Supported: false, Source: "reg-query"}
	}
	var enabled bool
	var server string
	lines := strings.Split(strings.ReplaceAll(output, "\r\n", "\n"), "\n")
	for _, raw := range lines {
		fields := strings.Fields(raw)
		if len(fields) < 3 {
			continue
		}
		name := strings.ToLower(fields[0])
		if name == "proxyenable" {
			val := strings.ToLower(fields[2])
			enabled = val == "0x1" || val == "1"
		} else if name == "proxyserver" {
			// ProxyServer 值本身不含空格或保留后续字段拼接
			server = strings.TrimSpace(strings.Join(fields[2:], " "))
		}
	}
	return SysProxyStatus{
		Supported: true,
		Enabled:   enabled,
		Server:    server,
		Source:    "reg-query",
	}
}

func normalizeProxyEntry(entry string) string {
	e := strings.TrimSpace(entry)
	if idx := strings.Index(e, "="); idx >= 0 {
		e = strings.TrimSpace(e[idx+1:])
	}
	lower := strings.ToLower(e)
	for _, prefix := range []string{"http://", "https://", "socks://", "socks5://"} {
		if strings.HasPrefix(lower, prefix) {
			e = e[len(prefix):]
			break
		}
	}
	return strings.TrimRight(strings.TrimSpace(e), "/")
}

func proxyServerMatchesTarget(server, expectedHostPort string) bool {
	target := strings.ToLower(strings.TrimSpace(expectedHostPort))
	if target == "" || strings.TrimSpace(server) == "" {
		return false
	}
	altTarget := ""
	if strings.HasPrefix(target, "127.0.0.1:") {
		altTarget = "localhost:" + strings.TrimPrefix(target, "127.0.0.1:")
	}

	parts := strings.Split(server, ";")
	for _, p := range parts {
		norm := strings.ToLower(normalizeProxyEntry(p))
		if norm == "" {
			continue
		}
		if norm == target || (altTarget != "" && norm == altTarget) {
			return true
		}
	}
	return false
}

func shouldDisableSysProxy(status SysProxyStatus, expectedHostPort string) (bool, string) {
	if !status.Supported {
		return false, "未能确认当前系统代理状态，保留现役代理配置"
	}
	if !status.Enabled {
		return false, "系统代理当前未开启，无需关闭"
	}
	if !proxyServerMatchesTarget(status.Server, expectedHostPort) {
		return false, fmt.Sprintf("检测到外部系统代理 (%s)，已按安全策略保留", status.Server)
	}
	return true, fmt.Sprintf("检测到 HiNetManager 系统代理 (%s)，准备关闭", status.Server)
}

func splitHostPortCompat(hostPort string) (string, string) {
	raw := strings.TrimSpace(hostPort)
	if raw == "" {
		return defaultMixedHost, defaultMixedPort
	}
	idx := strings.LastIndex(raw, ":")
	if idx <= 0 || idx >= len(raw)-1 {
		return defaultMixedHost, defaultMixedPort
	}
	return raw[:idx], raw[idx+1:]
}

func buildSysProxyOffArgs(expectedHostPort string) [][]string {
	host, port := splitHostPortCompat(expectedHostPort)
	return [][]string{
		{"off", host, port},
		{"off"},
	}
}
