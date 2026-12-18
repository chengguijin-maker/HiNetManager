//go:build windows

package main

import (
	"fmt"
	"math"
	"syscall"
	"unsafe"
)

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")
	modGdi32    = syscall.NewLazyDLL("gdi32.dll")
	modShcore   = syscall.NewLazyDLL("shcore.dll")

	procCreateMutexW           = modKernel32.NewProc("CreateMutexW")
	procGetModuleHandleW       = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW       = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW        = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW         = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow          = modUser32.NewProc("DestroyWindow")
	procGetMessageW            = modUser32.NewProc("GetMessageW")
	procTranslateMessage       = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW       = modUser32.NewProc("DispatchMessageW")
	procPostQuitMessage        = modUser32.NewProc("PostQuitMessage")
	procPostMessageW           = modUser32.NewProc("PostMessageW")
	procRegisterWindowMessageW = modUser32.NewProc("RegisterWindowMessageW")
	procFindWindowW            = modUser32.NewProc("FindWindowW")
	procSetForegroundWindow    = modUser32.NewProc("SetForegroundWindow")
	procShowWindow             = modUser32.NewProc("ShowWindow")
	procGetCursorPos           = modUser32.NewProc("GetCursorPos")
	procCreatePopupMenu        = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW            = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu         = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu            = modUser32.NewProc("DestroyMenu")
	procCreateIconIndirect     = modUser32.NewProc("CreateIconIndirect")
	procDestroyIcon            = modUser32.NewProc("DestroyIcon")
	procShellNotifyIconW       = modShell32.NewProc("Shell_NotifyIconW")
	procShellExecuteW          = modShell32.NewProc("ShellExecuteW")
	procCreateDIBSection       = modGdi32.NewProc("CreateDIBSection")
	procCreateBitmap           = modGdi32.NewProc("CreateBitmap")
	procDeleteObject           = modGdi32.NewProc("DeleteObject")
	procSetProcessDpiAwareness = modShcore.NewProc("SetProcessDpiAwareness")
)

const (
	wmDestroy    = 0x0002
	wmCommand    = 0x0111
	wmLButtonUp  = 0x0202
	wmLButtonDbl = 0x0203
	wmRButtonUp  = 0x0205
	wmContext    = 0x007B
	wmApp        = 0x8000

	wmTrayCallback = wmApp + 1
	wmWakeWindow   = wmApp + 2
	wmStateUpdated = wmApp + 3

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo     = 0x00000010
	niifInfo    = 0x00000001
	niifWarning = 0x00000002
	niifError   = 0x00000003

	mfString    = 0x00000000
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmReturnCmd   = 0x0100

	swHide    = 0
	swRestore = 9
	swShow    = 5

	errorAlreadyExists = 183
)

type point struct {
	X int32
	Y int32
}

type msg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      point
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type bitmapInfoHeader struct {
	BiSize          uint32
	BiWidth         int32
	BiHeight        int32
	BiPlanes        uint16
	BiBitCount      uint16
	BiCompression   uint32
	BiSizeImage     uint32
	BiXPelsPerMeter int32
	BiYPelsPerMeter int32
	BiClrUsed       uint32
	BiClrImportant  uint32
}

type iconInfo struct {
	FIcon    int32
	XHotspot uint32
	YHotspot uint32
	HbmMask  uintptr
	HbmColor uintptr
}

func enablePerMonitorDpi() {
	if procSetProcessDpiAwareness.Find() == nil {
		_, _, _ = procSetProcessDpiAwareness.Call(2)
	}
}

func acquireSingleInstanceMutex(name string) (uintptr, bool, error) {
	pName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, false, err
	}
	h, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(pName)))
	if h == 0 {
		return 0, false, callErr
	}
	if errno, ok := callErr.(syscall.Errno); ok && errno == errorAlreadyExists {
		return h, true, nil
	}
	return h, false, nil
}

func findWindowByTitle(className, title string) uintptr {
	var pClass, pTitle *uint16
	if className != "" {
		pClass, _ = syscall.UTF16PtrFromString(className)
	}
	if title != "" {
		pTitle, _ = syscall.UTF16PtrFromString(title)
	}
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(pClass)), uintptr(unsafe.Pointer(pTitle)))
	return hwnd
}

func focusWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(hwnd, swRestore)
	_, _, _ = procShowWindow.Call(hwnd, swShow)
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

func createColorCircleIcon(r, g, b uint8) (uintptr, error) {
	const size = 32
	bmi := bitmapInfoHeader{
		BiSize:     uint32(unsafe.Sizeof(bitmapInfoHeader{})),
		BiWidth:    size,
		BiHeight:   -size, // top-down
		BiPlanes:   1,
		BiBitCount: 32,
	}
	var bits unsafe.Pointer
	hColor, _, err := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bmi)), 0, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if hColor == 0 || bits == nil {
		return 0, fmt.Errorf("CreateDIBSection failed: %v", err)
	}
	defer procDeleteObject.Call(hColor)

	pixels := unsafe.Slice((*uint32)(bits), size*size)
	cx, cy := float64(size-1)/2.0, float64(size-1)/2.0
	outerR := 13.5
	innerR := 10.5

	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			dx := float64(x) - cx
			dy := float64(y) - cy
			dist := math.Hypot(dx, dy)
			var alpha uint8
			var pr, pg, pb uint8
			if dist <= innerR {
				alpha = 255
				pr, pg, pb = r, g, b
			} else if dist <= outerR {
				// white ring border
				alpha = 255
				pr, pg, pb = 245, 248, 255
			} else if dist <= outerR+1.0 {
				t := 1.0 - (dist - outerR)
				alpha = uint8(t * 255)
				pr, pg, pb = 245, 248, 255
			}
			// Premultiplied BGRA
			pmR := uint32(uint16(pr) * uint16(alpha) / 255)
			pmG := uint32(uint16(pg) * uint16(alpha) / 255)
			pmB := uint32(uint16(pb) * uint16(alpha) / 255)
			pixels[y*size+x] = (uint32(alpha) << 24) | (pmR << 16) | (pmG << 8) | pmB
		}
	}

	hMask, _, err := procCreateBitmap.Call(size, size, 1, 1, 0)
	if hMask == 0 {
		return 0, fmt.Errorf("CreateBitmap failed: %v", err)
	}
	defer procDeleteObject.Call(hMask)

	ii := iconInfo{
		FIcon:    1,
		HbmMask:  hMask,
		HbmColor: hColor,
	}
	hIcon, _, err := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	if hIcon == 0 {
		return 0, fmt.Errorf("CreateIconIndirect failed: %v", err)
	}
	return hIcon, nil
}

func copyUTF16Fixed(dst []uint16, s string) {
	u16, err := syscall.UTF16FromString(s)
	if err != nil {
		return
	}
	n := len(u16)
	if n > len(dst) {
		n = len(dst)
	}
	copy(dst[:n], u16[:n])
	if len(dst) > 0 {
		dst[len(dst)-1] = 0
	}
}

func shellNotifyIcon(action uint32, data *notifyIconDataW) bool {
	ret, _, _ := procShellNotifyIconW.Call(uintptr(action), uintptr(unsafe.Pointer(data)))
	return ret != 0
}

func registerWindowMessage(name string) uint32 {
	pName, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	ret, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(pName)))
	return uint32(ret)
}

func shellExecuteRunAs(file, params, workDir string) error {
	pVerb, err := syscall.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	pFile, err := syscall.UTF16PtrFromString(file)
	if err != nil {
		return err
	}
	var pParams, pDir *uint16
	if params != "" {
		pParams, err = syscall.UTF16PtrFromString(params)
		if err != nil {
			return err
		}
	}
	if workDir != "" {
		pDir, err = syscall.UTF16PtrFromString(workDir)
		if err != nil {
			return err
		}
	}
	ret, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(pVerb)),
		uintptr(unsafe.Pointer(pFile)),
		uintptr(unsafe.Pointer(pParams)),
		uintptr(unsafe.Pointer(pDir)),
		swHide,
	)
	if ret <= 32 {
		return fmt.Errorf("ShellExecuteW runas failed (code=%d): %v", ret, callErr)
	}
	return nil
}
