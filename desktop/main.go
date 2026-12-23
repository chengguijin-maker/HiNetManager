//go:build windows

package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"github.com/jchv/go-webview2"
)

const windowTitle = "HiNetManager 全局网络中心"

type overviewResp struct {
	Ok              bool   `json:"ok"`
	Sandbox         bool   `json:"sandbox"`
	TakeoverMode    string `json:"takeover_mode"`
	ProfileMode     string `json:"profile_mode"`
	KernelReachable *bool  `json:"kernelReachable"`
	Status          struct {
		Running  bool   `json:"running"`
		WebuiUrl string `json:"webuiUrl"`
	} `json:"status"`
}

type trayState struct {
	mu              sync.RWMutex
	hubReachable    bool
	kernelReachable bool
	sandbox         bool
	takeoverMode    string
	profileMode     string
	zashboardUrl    string
}

func (s *trayState) snapshot() TraySnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return TraySnapshot{
		HubReachable:    s.hubReachable,
		KernelReachable: s.kernelReachable,
		Sandbox:         s.sandbox,
		TakeoverMode:    s.takeoverMode,
		ProfileMode:     s.profileMode,
	}
}

type selfTestReport struct {
	Ok              bool   `json:"ok"`
	TrayRegistered  bool   `json:"trayRegistered"`
	WindowVerified  bool   `json:"windowVerified"`
	WebviewEngine   string `json:"webviewEngine"`
	HubUrl          string `json:"hubUrl"`
	HubReachable    bool   `json:"hubReachable"`
	KernelReachable bool   `json:"kernelReachable"`
	TrayState       string `json:"trayState"`
	TakeoverMode    string `json:"takeoverMode"`
	ProfileMode     string `json:"profileMode"`
	Error           string `json:"error,omitempty"`
}

func defaultUserDataDir(hubUrl string) string {
	exePath, _ := os.Executable()
	return resolveUserDataDir(exePath, hubUrl, os.Getenv)
}

func fetchHubStatusOnce(client *http.Client, hubUrl, apiPath string) (*overviewResp, int, error) {
	resp, err := client.Get(hubUrl + apiPath)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, resp.StatusCode, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	var ov overviewResp
	if err := json.Unmarshal(body, &ov); err != nil {
		return nil, resp.StatusCode, err
	}
	return &ov, resp.StatusCode, nil
}

// fetchOverview 优先走轻量 /api/status（只查 /version 与 PID，不聚合全部代理/规则），
// 兼容旧版 Hub 时回退 /api/overview。
func fetchOverview(hubUrl string) (*overviewResp, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	ov, status, err := fetchHubStatusOnce(client, hubUrl, "api/status")
	if err == nil {
		return ov, nil
	}
	if status == http.StatusNotFound {
		ov2, _, err2 := fetchHubStatusOnce(client, hubUrl, "api/overview")
		return ov2, err2
	}
	return nil, err
}

func probeEndpoints(hubUrl, kernelVersionURL string) (*overviewResp, error, bool) {
	var (
		ov       *overviewResp
		ovErr    error
		kernelOk bool
	)
	ov, ovErr = fetchOverview(hubUrl)
	if ovErr == nil && ov != nil && ov.KernelReachable != nil {
		kernelOk = *ov.KernelReachable
	} else {
		kernelOk = probeKernelVersion(kernelVersionURL, kernelProbeTimeout)
	}
	return ov, ovErr, kernelOk
}

func postMode(hubUrl string, payload map[string]string) error {
	b, _ := json.Marshal(payload)
	client := &http.Client{Timeout: 12 * time.Second}
	resp, err := client.Post(hubUrl+"api/mode", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func findMsEdgePath() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), "Microsoft", "Edge", "Application", "msedge.exe"),
		filepath.Join(os.Getenv("ProgramFiles"), "Microsoft", "Edge", "Application", "msedge.exe"),
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, p := range candidates {
		if p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if p, err := exec.LookPath("msedge.exe"); err == nil {
		return p
	}
	return ""
}

func runWindowWorker(targetUrl, userDataDir string, verifyOnly bool) {
	runtime.LockOSThread()
	enablePerMonitorDpi()
	_ = os.MkdirAll(userDataDir, 0o755)

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  userDataDir,
		WindowOptions: webview2.WindowOptions{
			Title:  windowTitle,
			Width:  1280,
			Height: 820,
			Center: true,
		},
	})

	if w != nil {
		if verifyOnly {
			w.Navigate("about:blank")
			w.Destroy()
			fmt.Println(`{"ok":true,"engine":"webview2"}`)
			return
		}
		w.Navigate(targetUrl)
		w.Run()
		w.Destroy()
		return
	}

	edge := findMsEdgePath()
	if edge == "" {
		if verifyOnly {
			fmt.Println(`{"ok":false,"error":"WebView2 和 msedge.exe 均不可用"}`)
		}
		os.Exit(1)
	}
	if verifyOnly {
		fmt.Println(`{"ok":true,"engine":"msedge-app"}`)
		return
	}
	cmd := exec.Command(edge, "--app="+targetUrl, "--user-data-dir="+userDataDir)
	_ = cmd.Run()
}

func verifyWindowSubprocess(exePath, targetUrl, userDataDir string) (bool, string, error) {
	cmd := exec.Command(exePath, "--window-worker", "--verify-only", "--url", targetUrl, "--user-data-dir", userDataDir)
	var stderrBuf bytes.Buffer
	cmd.Stderr = &stderrBuf
	out, err := cmd.Output()
	if err != nil {
		return false, "", fmt.Errorf("window-worker verify failed: %v (%s)", err, strings.TrimSpace(stderrBuf.String()))
	}
	var res struct {
		Ok     bool   `json:"ok"`
		Engine string `json:"engine"`
		Error  string `json:"error"`
	}
	if jErr := json.Unmarshal(bytes.TrimSpace(out), &res); jErr != nil || !res.Ok {
		return false, "", fmt.Errorf("unexpected verify output: %s", strings.TrimSpace(string(out)))
	}
	return true, res.Engine, nil
}

func runSelfTest(hubUrl, userDataDir, selfTestOut string) {
	runtime.LockOSThread()
	enablePerMonitorDpi()

	rep := selfTestReport{
		HubUrl: hubUrl,
	}

	// 1. Mutex check
	_, _, mErr := acquireSingleInstanceMutex(`Local\HiNetDesktop_selftest_` + shortHash(hubUrl))
	if mErr != nil {
		rep.Error = fmt.Sprintf("mutex failed: %v", mErr)
		writeSelfTestReport(rep, selfTestOut)
		os.Exit(1)
	}

	// 2. Dual probe (Hub overview + Kernel /version)
	kernelEp := deriveKernelEndpoint(hubUrl)
	ov, ovErr, kernelOk := probeEndpoints(hubUrl, kernelEp.VersionURL)
	rep.KernelReachable = kernelOk
	snap := TraySnapshot{
		KernelReachable: kernelOk,
		Sandbox:         kernelEp.Sandbox,
		TakeoverMode:    defaultTakeoverMode,
		ProfileMode:     defaultProfileMode,
	}
	if ovErr == nil && ov != nil {
		rep.HubReachable = true
		rep.TakeoverMode = ov.TakeoverMode
		rep.ProfileMode = ov.ProfileMode
		snap.HubReachable = true
		snap.Sandbox = ov.Sandbox || kernelEp.Sandbox
		if ov.TakeoverMode != "" {
			snap.TakeoverMode = ov.TakeoverMode
		}
		if ov.ProfileMode != "" {
			snap.ProfileMode = ov.ProfileMode
		}
	} else {
		rep.HubReachable = false
	}
	rep.TrayState = evaluateTrayVisual(snap).ColorKey

	// 3. Tray icon registration test
	hIcon, iErr := createColorCircleIcon(245, 158, 11)
	if iErr != nil {
		rep.Error = fmt.Sprintf("icon create failed: %v", iErr)
		writeSelfTestReport(rep, selfTestOut)
		os.Exit(1)
	}
	defer procDestroyIcon.Call(hIcon)

	hInst, _, _ := procGetModuleHandleW.Call(0)
	clsName, _ := syscall.UTF16PtrFromString("HiNetDesktopSelfTest_" + shortHash(hubUrl))
	wc := wndClassExW{
		CbSize: uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc: syscall.NewCallback(func(hwnd uintptr, m uint32, wp, lp uintptr) uintptr {
			r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(m), wp, lp)
			return r
		}),
		HInstance:     hInst,
		LpszClassName: clsName,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(clsName)), 0, 0, 0, 0, 0, 0, 0, hInst, 0)
	if hwnd != 0 {
		nid := notifyIconDataW{
			CbSize: uint32(unsafe.Sizeof(notifyIconDataW{})),
			HWnd:   hwnd,
			UID:    1,
			UFlags: nifIcon | nifTip,
			HIcon:  hIcon,
		}
		copyUTF16Fixed(nid.SzTip[:], "HiNetManager Self-Test")
		rep.TrayRegistered = shellNotifyIcon(nimAdd, &nid)
		if rep.TrayRegistered {
			_ = shellNotifyIcon(nimDelete, &nid)
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
	}

	// 4. WebView2 window worker verification
	exePath, _ := os.Executable()
	verified, engine, wErr := verifyWindowSubprocess(exePath, hubUrl, userDataDir)
	rep.WindowVerified = verified
	rep.WebviewEngine = engine
	if wErr != nil {
		rep.Error = wErr.Error()
		writeSelfTestReport(rep, selfTestOut)
		os.Exit(1)
	}

	rep.Ok = rep.TrayRegistered && rep.WindowVerified
	writeSelfTestReport(rep, selfTestOut)
	if !rep.Ok {
		os.Exit(1)
	}
}

func writeSelfTestReport(rep selfTestReport, outPath string) {
	b, _ := json.MarshalIndent(rep, "", "  ")
	if outPath != "" {
		_ = os.MkdirAll(filepath.Dir(outPath), 0o755)
		_ = os.WriteFile(outPath, append(b, '\n'), 0o644)
	}
	fmt.Println(string(b))
}

const (
	cmdOpenHub = 1001 + iota
	cmdOpenZashboard
	cmdModeTun
	cmdModeSysProxy
	cmdModePortOnly
	cmdProfileCompany
	cmdProfileAntiGfw
	cmdRescueRestore
	cmdRescueNative
	cmdRescueRestartHub
	cmdRefreshNow
	cmdExitTray
)

func runTrayDaemon(hubUrl, userDataDir string, minimized bool) {
	runtime.LockOSThread()
	enablePerMonitorDpi()

	hash := shortHash(hubUrl)
	trayClass := "HiNetDesktopTray_" + hash
	_, alreadyExists, mErr := acquireSingleInstanceMutex(`Local\HiNetDesktop_` + hash)
	if mErr != nil {
		os.Exit(1)
	}
	if alreadyExists {
		if existing := findWindowByTitle(trayClass, ""); existing != 0 {
			_, _, _ = procPostMessageW.Call(existing, wmWakeWindow, 0, 0)
		}
		return
	}

	icons := map[string]uintptr{}
	iconColors := map[string][3]uint8{
		"green":   {34, 197, 94},
		"blue":    {59, 130, 246},
		"amber":   {245, 158, 11},
		"offline": {239, 68, 68},
	}
	for k, rgb := range iconColors {
		ic, err := createColorCircleIcon(rgb[0], rgb[1], rgb[2])
		if err == nil {
			icons[k] = ic
		}
	}
	defer func() {
		for _, ic := range icons {
			_, _, _ = procDestroyIcon.Call(ic)
		}
	}()

	kernelEp := deriveKernelEndpoint(hubUrl)
	state := &trayState{
		takeoverMode: defaultTakeoverMode,
		profileMode:  defaultProfileMode,
		zashboardUrl: kernelEp.ZashboardURL,
		sandbox:      kernelEp.Sandbox,
	}

	var childMu sync.Mutex
	var activeWorker *exec.Cmd
	exePath, _ := os.Executable()
	var rescueBusy atomic.Bool

	openWindow := func(urlToOpen string) {
		childMu.Lock()
		defer childMu.Unlock()
		if urlToOpen == hubUrl {
			if existingWin := findWindowByTitle("", windowTitle); existingWin != 0 {
				focusWindow(existingWin)
				return
			}
			if activeWorker != nil && activeWorker.Process != nil {
				_ = activeWorker.Process.Kill()
				activeWorker = nil
			}
		}
		cmd := exec.Command(exePath, "--window-worker", "--url", urlToOpen, "--user-data-dir", userDataDir)
		if err := cmd.Start(); err == nil {
			if urlToOpen == hubUrl {
				activeWorker = cmd
			}
			go func() {
				for i := 0; i < 20; i++ {
					time.Sleep(100 * time.Millisecond)
					if hwnd := findWindowByTitle("", windowTitle); hwnd != 0 {
						focusWindow(hwnd)
						break
					}
				}
			}()
			go func(c *exec.Cmd) {
				_ = c.Wait()
				childMu.Lock()
				if activeWorker == c {
					activeWorker = nil
				}
				childMu.Unlock()
			}(cmd)
		}
	}

	var trayHwnd uintptr
	nid := notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            icons["amber"],
	}

	var balloonMu sync.Mutex
	var pendingBalloon string
	var pendingBalloonFlags uint32 = niifInfo

	notifyBalloon := func(text string, infoFlags uint32) {
		if text != "" {
			balloonMu.Lock()
			pendingBalloon = text
			pendingBalloonFlags = infoFlags
			balloonMu.Unlock()
		}
		if trayHwnd != 0 {
			_, _, _ = procPostMessageW.Call(trayHwnd, wmStateUpdated, 0, 0)
		}
	}

	updateTrayVisual := func(balloon string, infoFlags uint32) {
		if trayHwnd == 0 {
			return
		}
		visual := evaluateTrayVisual(state.snapshot())
		if ic, ok := icons[visual.ColorKey]; ok {
			nid.HIcon = ic
		}

		nid.HWnd = trayHwnd
		nid.UFlags = nifMessage | nifIcon | nifTip
		copyUTF16Fixed(nid.SzTip[:], visual.Tooltip)
		if balloon != "" {
			if infoFlags == 0 {
				infoFlags = niifInfo
			}
			nid.UFlags |= nifInfo
			nid.DwInfoFlags = infoFlags
			copyUTF16Fixed(nid.SzInfoTitle[:], "HiNetManager")
			copyUTF16Fixed(nid.SzInfo[:], balloon)
		}
		if !shellNotifyIcon(nimModify, &nid) {
			_ = shellNotifyIcon(nimAdd, &nid)
		}
	}

	pollOnce := func() {
		ov, ovErr, kernelOk := probeEndpoints(hubUrl, kernelEp.VersionURL)
		state.mu.Lock()
		state.kernelReachable = kernelOk
		if ovErr != nil || ov == nil {
			state.hubReachable = false
		} else {
			state.hubReachable = true
			state.sandbox = ov.Sandbox || kernelEp.Sandbox
			if ov.TakeoverMode != "" {
				state.takeoverMode = ov.TakeoverMode
			}
			if ov.ProfileMode != "" {
				state.profileMode = ov.ProfileMode
			}
			if ov.Status.WebuiUrl != "" {
				state.zashboardUrl = ov.Status.WebuiUrl
			}
		}
		state.mu.Unlock()
		if trayHwnd != 0 {
			_, _, _ = procPostMessageW.Call(trayHwnd, wmStateUpdated, 0, 0)
		}
	}

	runRescueAsync := func(action func(exePath, hubUrl string) (string, bool)) {
		if !rescueBusy.CompareAndSwap(false, true) {
			notifyBalloon("已有应急操作正在执行中，请稍候", niifWarning)
			return
		}
		go func() {
			defer rescueBusy.Store(false)
			msg, ok := action(exePath, hubUrl)
			pollOnce()
			flags := uint32(niifInfo)
			if !ok {
				flags = niifWarning
			}
			notifyBalloon(msg, flags)
		}()
	}

	showContextMenu := func(hwnd uintptr) {
		hMenu, _, _ := procCreatePopupMenu.Call()
		if hMenu == 0 {
			return
		}
		defer procDestroyMenu.Call(hMenu)

		state.mu.RLock()
		tMode := state.takeoverMode
		pMode := state.profileMode
		state.mu.RUnlock()

		addItem := func(id uintptr, label string, checked bool) {
			flags := uintptr(mfString)
			if checked {
				flags |= mfChecked
			}
			pText, _ := syscall.UTF16PtrFromString(label)
			_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(pText)))
		}
		addSep := func() {
			_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
		}

		addItem(cmdOpenHub, "打开 HiNet 全局中心", false)
		addItem(cmdOpenZashboard, "打开 Zashboard 实时面板", false)
		addSep()
		addItem(cmdModeTun, "接管模式: TUN 全局", tMode == "tun")
		addItem(cmdModeSysProxy, "接管模式: 系统代理 (sysproxy)", tMode == "system_proxy")
		addItem(cmdModePortOnly, "接管模式: 仅端口监听", tMode == "port_only")
		addSep()
		addItem(cmdProfileCompany, "分流场景: 公司办公直连", pMode == "company_direct")
		addItem(cmdProfileAntiGfw, "分流场景: 抗污染海外代理", pMode == "cn_anti_gfw")
		addSep()
		addItem(cmdRescueRestore, "应急: 恢复上次正常网络", false)
		addItem(cmdRescueNative, "应急: 退回 Windows 原生网络 (停接管)", false)
		addItem(cmdRescueRestartHub, "应急: 仅重启管理界面 (不动核心)", false)
		addSep()
		addItem(cmdRefreshNow, "立即刷新状态", false)
		addItem(cmdExitTray, "退出桌面托盘 (后台服务继续运行)", false)

		var pt point
		_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
		_, _, _ = procSetForegroundWindow.Call(hwnd)
		cmdId, _, _ := procTrackPopupMenu.Call(hMenu, tpmRightButton|tpmBottomAlign|tpmReturnCmd, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
		if cmdId != 0 {
			_, _, _ = procPostMessageW.Call(hwnd, wmCommand, cmdId, 0)
		}
	}

	wmTaskbarCreated := registerWindowMessage("TaskbarCreated")

	wndProc := syscall.NewCallback(func(hwnd uintptr, message uint32, wParam, lParam uintptr) uintptr {
		if wmTaskbarCreated != 0 && message == wmTaskbarCreated {
			nid.HWnd = hwnd
			_ = shellNotifyIcon(nimAdd, &nid)
			updateTrayVisual("", niifInfo)
			return 0
		}
		switch message {
		case wmTrayCallback:
			switch uint32(lParam) {
			case wmLButtonUp, wmLButtonDbl:
				openWindow(hubUrl)
			case wmRButtonUp, wmContext:
				showContextMenu(hwnd)
			}
			return 0
		case wmWakeWindow:
			updateTrayVisual("", niifInfo)
			openWindow(hubUrl)
			return 0
		case wmStateUpdated:
			balloonMu.Lock()
			msgText := pendingBalloon
			msgFlags := pendingBalloonFlags
			pendingBalloon = ""
			pendingBalloonFlags = niifInfo
			balloonMu.Unlock()
			updateTrayVisual(msgText, msgFlags)
			return 0
		case wmCommand:
			switch int(wParam & 0xffff) {
			case cmdOpenHub:
				openWindow(hubUrl)
			case cmdOpenZashboard:
				state.mu.RLock()
				zUrl := state.zashboardUrl
				state.mu.RUnlock()
				openWindow(zUrl)
			case cmdModeTun:
				go func() {
					if err := postMode(hubUrl, map[string]string{"takeover_mode": "tun"}); err == nil {
						pollOnce()
						notifyBalloon("已切换接管模式: TUN 全局", niifInfo)
					} else {
						notifyBalloon(fmt.Sprintf("切换接管模式失败: %v", err), niifWarning)
					}
				}()
			case cmdModeSysProxy:
				go func() {
					if err := postMode(hubUrl, map[string]string{"takeover_mode": "system_proxy"}); err == nil {
						pollOnce()
						notifyBalloon("已切换接管模式: 系统代理", niifInfo)
					} else {
						notifyBalloon(fmt.Sprintf("切换接管模式失败: %v", err), niifWarning)
					}
				}()
			case cmdModePortOnly:
				go func() {
					if err := postMode(hubUrl, map[string]string{"takeover_mode": "port_only"}); err == nil {
						pollOnce()
						notifyBalloon("已切换接管模式: 仅端口监听", niifInfo)
					} else {
						notifyBalloon(fmt.Sprintf("切换接管模式失败: %v", err), niifWarning)
					}
				}()
			case cmdProfileCompany:
				go func() {
					if err := postMode(hubUrl, map[string]string{"profile_mode": "company_direct"}); err == nil {
						pollOnce()
						notifyBalloon("已切换分流场景: 公司办公直连", niifInfo)
					} else {
						notifyBalloon(fmt.Sprintf("切换分流场景失败: %v", err), niifWarning)
					}
				}()
			case cmdProfileAntiGfw:
				go func() {
					if err := postMode(hubUrl, map[string]string{"profile_mode": "cn_anti_gfw"}); err == nil {
						pollOnce()
						notifyBalloon("已切换分流场景: 抗污染海外代理", niifInfo)
					} else {
						notifyBalloon(fmt.Sprintf("切换分流场景失败: %v", err), niifWarning)
					}
				}()
			case cmdRescueRestore:
				runRescueAsync(runRescueRestore)
			case cmdRescueNative:
				runRescueAsync(runRescueNativeNetwork)
			case cmdRescueRestartHub:
				runRescueAsync(runRescueRestartHub)
			case cmdRefreshNow:
				go pollOnce()
			case cmdExitTray:
				_ = shellNotifyIcon(nimDelete, &nid)
				_, _, _ = procDestroyWindow.Call(hwnd)
			}
			return 0
		case wmDestroy:
			_ = shellNotifyIcon(nimDelete, &nid)
			_, _, _ = procPostQuitMessage.Call(0)
			return 0
		}
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(message), wParam, lParam)
		return r
	})

	hInst, _, _ := procGetModuleHandleW.Call(0)
	pCls, _ := syscall.UTF16PtrFromString(trayClass)
	wc := wndClassExW{
		CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		LpfnWndProc:   wndProc,
		HInstance:     hInst,
		LpszClassName: pCls,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	trayHwnd, _, _ = procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(pCls)), uintptr(unsafe.Pointer(pCls)), 0, 0, 0, 0, 0, 0, 0, hInst, 0)
	if trayHwnd == 0 {
		os.Exit(1)
	}

	nid.HWnd = trayHwnd
	copyUTF16Fixed(nid.SzTip[:], "HiNetManager 初始化中...")
	_ = shellNotifyIcon(nimAdd, &nid)

	go func() {
		pollOnce()
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			pollOnce()
		}
	}()

	if !minimized {
		openWindow(hubUrl)
	}

	var m msg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func main() {
	hubUrlFlag := flag.String("hub-url", "http://127.0.0.1:19091/", "Hub URL")
	minimizedFlag := flag.Bool("minimized", false, "Start minimized to system tray")
	userDataDirFlag := flag.String("user-data-dir", "", "WebView2 user data directory")
	windowWorkerFlag := flag.Bool("window-worker", false, "Internal WebView2 window worker")
	urlFlag := flag.String("url", "", "Target URL for window worker")
	verifyOnlyFlag := flag.Bool("verify-only", false, "Verify WebView2 creation and exit")
	selfTestFlag := flag.Bool("self-test", false, "Run desktop self-test and exit")
	selfTestOutFlag := flag.String("self-test-out", "", "Path to write self-test JSON")
	flag.Parse()

	hubUrl := normalizeHubUrl(*hubUrlFlag)
	userDataDir := strings.TrimSpace(*userDataDirFlag)
	if userDataDir == "" {
		userDataDir = defaultUserDataDir(hubUrl)
	}

	if *windowWorkerFlag {
		target := strings.TrimSpace(*urlFlag)
		if target == "" {
			target = hubUrl
		}
		runWindowWorker(target, userDataDir, *verifyOnlyFlag)
		return
	}

	if *selfTestFlag {
		runSelfTest(hubUrl, userDataDir, strings.TrimSpace(*selfTestOutFlag))
		return
	}

	runTrayDaemon(hubUrl, userDataDir, *minimizedFlag)
}
