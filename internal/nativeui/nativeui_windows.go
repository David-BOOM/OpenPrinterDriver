//go:build windows

package nativeui

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/David-BOOM/OpenPrinterDriver/internal/osprint"
	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/David-BOOM/OpenPrinterDriver/internal/webui"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// Win32 system DLLs loaded exclusively from System32 via NewLazySystemDLL.
var (
	modUser32   = windows.NewLazySystemDLL("user32.dll")
	modKernel32 = windows.NewLazySystemDLL("kernel32.dll")
	modGdi32    = windows.NewLazySystemDLL("gdi32.dll")
	modComctl32 = windows.NewLazySystemDLL("comctl32.dll")
	modComdlg32 = windows.NewLazySystemDLL("comdlg32.dll")
	modShell32  = windows.NewLazySystemDLL("shell32.dll")
	modDwmapi   = windows.NewLazySystemDLL("dwmapi.dll")

	procRegisterClassExW          = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW           = modUser32.NewProc("CreateWindowExW")
	procDestroyWindow             = modUser32.NewProc("DestroyWindow")
	procShowWindow                = modUser32.NewProc("ShowWindow")
	procUpdateWindow              = modUser32.NewProc("UpdateWindow")
	procSetForegroundWindow       = modUser32.NewProc("SetForegroundWindow")
	procGetMessageW               = modUser32.NewProc("GetMessageW")
	procTranslateMessage          = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW          = modUser32.NewProc("DispatchMessageW")
	procPostMessageW              = modUser32.NewProc("PostMessageW")
	procSendMessageW              = modUser32.NewProc("SendMessageW")
	procPostQuitMessage           = modUser32.NewProc("PostQuitMessage")
	procDefWindowProcW            = modUser32.NewProc("DefWindowProcW")
	procGetClientRect             = modUser32.NewProc("GetClientRect")
	procMoveWindow                = modUser32.NewProc("MoveWindow")
	procInvalidateRect            = modUser32.NewProc("InvalidateRect")
	procBeginPaint                = modUser32.NewProc("BeginPaint")
	procEndPaint                  = modUser32.NewProc("EndPaint")
	procFillRect                  = modUser32.NewProc("FillRect")
	procDrawTextW                 = modUser32.NewProc("DrawTextW")
	procMessageBoxW               = modUser32.NewProc("MessageBoxW")
	procGetWindowTextW            = modUser32.NewProc("GetWindowTextW")
	procGetWindowTextLengthW      = modUser32.NewProc("GetWindowTextLengthW")
	procSetWindowTextW            = modUser32.NewProc("SetWindowTextW")
	procEnableWindow              = modUser32.NewProc("EnableWindow")
	procSetFocus                  = modUser32.NewProc("SetFocus")
	procLoadCursorW               = modUser32.NewProc("LoadCursorW")
	procLoadIconW                 = modUser32.NewProc("LoadIconW")
	procCreatePopupMenu           = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW               = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu            = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu               = modUser32.NewProc("DestroyMenu")
	procGetCursorPos              = modUser32.NewProc("GetCursorPos")
	procSetTimer                  = modUser32.NewProc("SetTimer")
	procKillTimer                 = modUser32.NewProc("KillTimer")
	procGetDpiForWindow           = modUser32.NewProc("GetDpiForWindow")
	procSetProcessDpiAwarenessCtx = modUser32.NewProc("SetProcessDpiAwarenessContext")
	procSetProcessDPIAware        = modUser32.NewProc("SetProcessDPIAware")

	procGetModuleHandleW = modKernel32.NewProc("GetModuleHandleW")

	procCreateFontW       = modGdi32.NewProc("CreateFontW")
	procDeleteObject      = modGdi32.NewProc("DeleteObject")
	procSelectObject      = modGdi32.NewProc("SelectObject")
	procCreateSolidBrush  = modGdi32.NewProc("CreateSolidBrush")
	procSetBkMode         = modGdi32.NewProc("SetBkMode")
	procSetTextColor      = modGdi32.NewProc("SetTextColor")
	procStretchDIBits     = modGdi32.NewProc("StretchDIBits")
	procSetStretchBltMode = modGdi32.NewProc("SetStretchBltMode")

	procInitCommonControlsEx = modComctl32.NewProc("InitCommonControlsEx")
	procGetOpenFileNameW     = modComdlg32.NewProc("GetOpenFileNameW")
	procShellNotifyIconW     = modShell32.NewProc("Shell_NotifyIconW")
	procDwmSetWindowAttr     = modDwmapi.NewProc("DwmSetWindowAttribute")
)

// Win32 constants.
const (
	winCSHRedraw = 0x0002
	winCSVRedraw = 0x0001

	wsOverlappedWindow = 0x00CF0000
	wsPopupWindow      = 0x80880000
	wsCaption          = 0x00C00000
	wsSysMenu          = 0x00080000
	wsChild            = 0x40000000
	wsVisible          = 0x10000000
	wsTabStop          = 0x00010000
	wsBorder           = 0x00800000
	wsVScroll          = 0x00200000
	wsClipChildren     = 0x02000000
	wsExClientEdge     = 0x00000200
	wsExDlgModalFrame  = 0x00000001

	bsPushButton    = 0x00000000
	bsDefPushButton = 0x00000001
	bsAutoCheckBox  = 0x00000003
	bmGetCheck      = 0x00F0
	bmSetCheck      = 0x00F1
	bstChecked      = 1

	esAutoHScroll = 0x0080

	cbsDropDownList = 0x0003
	cbAddString     = 0x0143
	cbResetContent  = 0x014B
	cbSetCurSel     = 0x014E
	cbGetCurSel     = 0x0147
	cbnSelChange    = 1

	ssLeft      = 0x0000
	ssNoPrefix  = 0x0080
	enChange    = 0x0300
	bnClicked   = 0
	colorWindow = 5
	colorBtnFac = 15

	wmDestroy    = 0x0002
	wmSize       = 0x0005
	wmPaint      = 0x000F
	wmClose      = 0x0010
	wmSetFont    = 0x0030
	wmNotify     = 0x004E
	wmNCDestroy  = 0x0082
	wmCommand    = 0x0111
	wmTimer      = 0x0113
	wmLButtonUp  = 0x0202
	wmLButtonDbl = 0x0203
	wmRButtonUp  = 0x0205
	wmApp        = 0x8000

	wmAppInvoke = wmApp + 1
	wmAppTray   = wmApp + 2
	wmAppQuit   = wmApp + 3

	sizeMinimized = 1

	swHide    = 0
	swShow    = 5
	swRestore = 9

	cwUseDefault = 0x80000000

	idcArrow       = 32512
	idiApplication = 32512

	iccListViewClasses = 0x00000001
	iccTabClasses      = 0x00000008
	iccStandardClasses = 0x00004000

	tcmInsertItemW = 0x133E
	tcmGetCurSel   = 0x130B
	tcmSetCurSel   = 0x130C
	tcifText       = 0x0001

	lvsReport        = 0x0001
	lvsSingleSel     = 0x0004
	lvsShowSelAlways = 0x0008
	lvsExFullRowSel  = 0x00000020
	lvsExDoubleBuf   = 0x00010000
	lvmDeleteAll     = 0x1009
	lvmGetNextItem   = 0x100C
	lvmSetExtStyle   = 0x1036
	lvmInsertItemW   = 0x104D
	lvmSetItemW      = 0x104C
	lvmInsertColW    = 0x1061
	lvniSelected     = 0x0002
	lvcfFmt          = 0x0001
	lvcfWidth        = 0x0002
	lvcfText         = 0x0004
	lvcfSubItem      = 0x0008
	lvifText         = 0x0001

	nimAdd        = 0x00000000
	nimModify     = 0x00000001
	nimDelete     = 0x00000002
	nifMessage    = 0x00000001
	nifIcon       = 0x00000002
	nifTip        = 0x00000004
	nifInfo       = 0x00000010
	niifInfo      = 0x00000001
	niifWarning   = 0x00000002
	mfString      = 0x00000000
	mfSeparator   = 0x00000800
	tpmRightBtn   = 0x0002
	tpmBottomAlgn = 0x0020

	ofnNoChangeDir    = 0x00000008
	ofnHideReadOnly   = 0x00000004
	ofnPathMustExist  = 0x00000800
	ofnFileMustExist  = 0x00001000
	mbOK              = 0x00000000
	mbOKCancel        = 0x00000001
	mbYesNo           = 0x00000004
	mbIconError       = 0x00000010
	mbIconWarning     = 0x00000030
	mbIconInformation = 0x00000040
	idOK              = 1
	idYes             = 6

	dtLeft          = 0x00000000
	dtVCenter       = 0x00000004
	dtSingleLine    = 0x00000020
	dtEndEllipsis   = 0x00008000
	transparentBk   = 1
	halftoneStretch = 4
	dibRGBColors    = 0
	srccopyROP      = 0x00CC0020
	cleartypeQual   = 5
	fwNormal        = 400
	fwSemibold      = 600
	fwBold          = 700
	defaultCharset  = 1

	dwmwaUseImmersiveDarkMode     = 20
	dwmwaUseImmersiveDarkModePrev = 19

	timerRefreshID = 1
)

// Control IDs.
const (
	idBtnAddPrinter = 1001
	idBtnRefresh    = 1002
	idTabControl    = 1003

	// Tab 0: Printers
	idPrintersList   = 1101
	idBtnTestPage    = 1102
	idBtnGoDirect    = 1103
	idBtnInstQueue   = 1104
	idBtnUninstQueue = 1105
	idBtnQuirks      = 1106
	idBtnRetrustP    = 1107
	idBtnUnpair      = 1108

	// Tab 1: Direct Print
	idDpPrinter     = 1201
	idDpFileEdit    = 1202
	idDpBrowse      = 1203
	idDpColor       = 1204
	idDpDuplex      = 1205
	idDpNUp         = 1206
	idDpNUpBorder   = 1207
	idDpNUpOrder    = 1208
	idDpMedia       = 1209
	idDpOrientation = 1210
	idDpScale       = 1211
	idDpQuality     = 1212
	idDpRanges      = 1213
	idDpCopies      = 1214
	idDpCollate     = 1215
	idDpPrintNow    = 1216

	// Tab 2: Jobs
	idJobsList        = 1301
	idBtnJobCancel    = 1302
	idBtnJobRetry     = 1303
	idBtnJobManualDup = 1304
	idBtnJobCert      = 1305
	idBtnJobConfirm   = 1306

	// Tab 3: Diagnostics
	idDiagList      = 1401
	idBtnDiagScan   = 1402
	idBtnDiagCreate = 1403

	// Tray menu commands
	idTrayOpen     = 2001
	idTrayDiscover = 2002
	idTrayTestPage = 2003
	idTrayExit     = 2004

	// Add Printer modal controls
	idAddDiscoverBtn = 3001
	idAddIP          = 3002
	idAddPort        = 3003
	idAddTransport   = 3004
	idAddProbeBtn    = 3005
	idAddCandList    = 3006
	idAddCreateQ     = 3007
	idAddPairBtn     = 3008
	idAddCloseBtn    = 3009

	// Quirks modal controls
	idQDisable100   = 3101
	idQBufferedLen  = 3102
	idQConnClose    = 3103
	idQForceIPP11   = 3104
	idQDisableCJob  = 3105
	idQWakeDelay    = 3106
	idQSheetBack    = 3107
	idQPreferredPDL = 3108
	idQSaveBtn      = 3109
	idQCancelBtn    = 3110
)

// Win32 structs aligned identically for Windows amd64 and arm64.
type winPoint struct{ X, Y int32 }
type winRect struct{ Left, Top, Right, Bottom int32 }

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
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

type initCommonControlsEx struct {
	DwSize uint32
	DwICC  uint32
}

type tcItemW struct {
	Mask        uint32
	DwState     uint32
	DwStateMask uint32
	PszText     *uint16
	CchTextMax  int32
	IImage      int32
	LParam      uintptr
}

type lvColumnW struct {
	Mask       uint32
	Fmt        int32
	Cx         int32
	PszText    *uint16
	CchTextMax int32
	ISubItem   int32
	IImage     int32
	IOrder     int32
	CxMin      int32
	CxDefault  int32
	CxIdeal    int32
}

type lvItemW struct {
	Mask       uint32
	IItem      int32
	ISubItem   int32
	State      uint32
	StateMask  uint32
	PszText    *uint16
	CchTextMax int32
	IImage     int32
	LParam     uintptr
	IIndent    int32
	IGroupId   int32
	CColumns   uint32
	PuColumns  *uint32
	PiColFmt   *int32
	IGroup     int32
}

type paintStruct struct {
	Hdc        uintptr
	FErase     int32
	RcPaint    winRect
	FRestore   int32
	FIncUpdate int32
	RgbReserve [32]byte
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
	GuidItem         windows.GUID
	HBalloonIcon     uintptr
}

type openFileNameW struct {
	LStructSize       uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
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

type bitmapInfo struct {
	Header bitmapInfoHeader
	Colors [1]uint32
}

// PreviewBitmap holds a 32-bit top-down BGRA DIB ready for Win32 StretchDIBits.
type PreviewBitmap struct {
	Width  int
	Height int
	Pixels []byte
	Info   bitmapInfo
}

// NRGBAtoPreviewBitmap converts an *image.NRGBA into a top-down 32-bit BGRA DIB
// suitable for GDI StretchDIBits with zero CGO or GDI+ dependencies.
func NRGBAtoPreviewBitmap(img *image.NRGBA) PreviewBitmap {
	if img == nil || img.Bounds().Empty() {
		return PreviewBitmap{}
	}
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	pix := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		sRow := img.Pix[y*img.Stride:]
		dRow := pix[y*w*4:]
		for x := 0; x < w; x++ {
			i := x * 4
			r, g, bl, a := sRow[i], sRow[i+1], sRow[i+2], sRow[i+3]
			if a < 0xFF {
				ai := int(a)
				inv := 255 - ai
				r = uint8((int(r)*ai + 255*inv + 127) / 255)
				g = uint8((int(g)*ai + 255*inv + 127) / 255)
				bl = uint8((int(bl)*ai + 255*inv + 127) / 255)
			}
			dRow[i] = bl
			dRow[i+1] = g
			dRow[i+2] = r
			dRow[i+3] = 0xFF
		}
	}
	return PreviewBitmap{
		Width:  w,
		Height: h,
		Pixels: pix,
		Info: bitmapInfo{
			Header: bitmapInfoHeader{
				BiSize:        uint32(unsafe.Sizeof(bitmapInfoHeader{})),
				BiWidth:       int32(w),
				BiHeight:      -int32(h), // negative height = top-down DIB
				BiPlanes:      1,
				BiBitCount:    32,
				BiCompression: 0, // BI_RGB
				BiSizeImage:   uint32(len(pix)),
			},
		},
	}
}

// scaleDPI scales a 96-DPI pixel measurement cleanly to dpi.
func scaleDPI(px, dpi int) int {
	if dpi <= 0 {
		dpi = 96
	}
	return (px*dpi + 48) / 96
}

// createSegoeUIFont creates a ClearType Segoe UI GDI HFONT scaled for dpi.
func createSegoeUIFont(dpi, ptSize int, weight int32) uintptr {
	if dpi <= 0 {
		dpi = 96
	}
	height := -int32((ptSize*dpi + 36) / 72)
	face, _ := windows.UTF16PtrFromString("Segoe UI")
	h, _, _ := procCreateFontW.Call(
		uintptr(height),
		0, 0, 0,
		uintptr(weight),
		0, 0, 0,
		defaultCharset,
		0, 0,
		cleartypeQual,
		0,
		uintptr(unsafe.Pointer(face)),
	)
	return h
}

func enablePerMonitorDPI() {
	if procSetProcessDpiAwarenessCtx.Find() == nil {
		// DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (DPI_AWARENESS_CONTEXT)-4
		ctxVal := ^uintptr(3)
		r, _, _ := procSetProcessDpiAwarenessCtx.Call(ctxVal)
		if r != 0 {
			return
		}
	}
	if procSetProcessDPIAware.Find() == nil {
		_, _, _ = procSetProcessDPIAware.Call()
	}
}

func isWindowsDarkModeEnabled() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	val, _, err := k.GetIntegerValue("AppsUseLightTheme")
	if err != nil {
		return false
	}
	return val == 0
}

func applyImmersiveDarkTitlebar(hwnd uintptr) {
	if !isWindowsDarkModeEnabled() || procDwmSetWindowAttr.Find() != nil {
		return
	}
	var enabled uint32 = 1
	hr, _, _ := procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkMode, uintptr(unsafe.Pointer(&enabled)), 4)
	if hr != 0 {
		_, _, _ = procDwmSetWindowAttr.Call(hwnd, dwmwaUseImmersiveDarkModePrev, uintptr(unsafe.Pointer(&enabled)), 4)
	}
}

// Global class registration & HWND -> state dispatch maps (zero unsafe.Pointer(uintptr) casts!).
const (
	winClassMain    = "OpenPrinterDriverMainWnd"
	winClassPreview = "OpenPrinterDriverPreviewBox"
	winClassSupply  = "OpenPrinterDriverSupplyStrip"
	winClassModal   = "OpenPrinterDriverModalDlg"
)

var (
	winClassesOnce sync.Once
	winClassesErr  error
	hInstanceCache uintptr

	wndMapMu     sync.RWMutex
	mainWndMap   = map[uintptr]*win32App{}
	prevWndMap   = map[uintptr]*win32App{}
	supplyWndMap = map[uintptr]*win32App{}
	modalWndMap  = map[uintptr]*win32Modal{}
)

func ensureWin32Classes() error {
	winClassesOnce.Do(func() {
		enablePerMonitorDPI()
		icce := initCommonControlsEx{
			DwSize: uint32(unsafe.Sizeof(initCommonControlsEx{})),
			DwICC:  iccListViewClasses | iccTabClasses | iccStandardClasses,
		}
		_, _, _ = procInitCommonControlsEx.Call(uintptr(unsafe.Pointer(&icce)))

		hInst, _, _ := procGetModuleHandleW.Call(0)
		hInstanceCache = hInst
		cursor, _, _ := procLoadCursorW.Call(0, idcArrow)
		icon, _, _ := procLoadIconW.Call(0, idiApplication)

		classes := []struct {
			name string
			proc uintptr
			bg   uintptr
		}{
			{winClassMain, syscall.NewCallback(win32MainWndProc), colorBtnFac + 1},
			{winClassPreview, syscall.NewCallback(win32PreviewWndProc), colorWindow + 1},
			{winClassSupply, syscall.NewCallback(win32SupplyWndProc), colorWindow + 1},
			{winClassModal, syscall.NewCallback(win32ModalWndProc), colorBtnFac + 1},
		}

		for _, cls := range classes {
			name16, err := windows.UTF16PtrFromString(cls.name)
			if err != nil {
				winClassesErr = err
				return
			}
			wc := wndClassExW{
				CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
				Style:         winCSHRedraw | winCSVRedraw,
				LpfnWndProc:   cls.proc,
				HInstance:     hInst,
				HIcon:         icon,
				HCursor:       cursor,
				HbrBackground: cls.bg,
				LpszClassName: name16,
				HIconSm:       icon,
			}
			atom, _, callErr := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
			if atom == 0 && !errors.Is(callErr, windows.ERROR_CLASS_ALREADY_EXISTS) {
				winClassesErr = fmt.Errorf("nativeui: RegisterClassExW(%s): %w", cls.name, callErr)
				return
			}
		}
	})
	return winClassesErr
}

// runPlatform launches the 100% pure-Go Native Win32 Desktop UI on Windows.
func (a *App) runPlatform(ctx context.Context) error {
	// F9 invariant: refuse to launch GUI or Tray inside headless Session 0 Windows Service.
	if isSvc, err := osprint.IsWindowsService(); err == nil && isSvc {
		return osprint.ErrSession0TrayForbidden
	}
	if err := ensureWin32Classes(); err != nil {
		return err
	}

	errCh := make(chan error, 1)
	go func() {
		// Pin the Win32 message loop strictly to one OS thread.
		// Every HWND call happens exclusively on this thread.
		// Background goroutines marshal back via PostMessageW(wmAppInvoke).
		// runtime.LockOSThread is called inside runWin32Loop.
		errCh <- runWin32Loop(ctx, a.ctrl, a.cfg)
	}()
	return <-errCh
}

type win32App struct {
	ctx        context.Context
	cancel     context.CancelFunc
	ctrl       *Controller
	cfg        Config
	hwnd       uintptr
	dpi        int
	fontNormal uintptr
	fontBold   uintptr
	fontTitle  uintptr
	hIcon      uintptr

	trayAdded bool
	activeTab int

	// Thread-safe UI-thread callback queue marshaled via wmAppInvoke.
	invMu sync.Mutex
	invQ  []func()

	// Cached preview bitmap painted on previewBox via StretchDIBits.
	previewMu   sync.RWMutex
	previewBmp  PreviewBitmap
	previewInfo string

	// Cached lists in sync with ListView row indices (UI thread only).
	printers     []webui.PrinterView
	jobs         []webui.JobView
	diagQueues   []osprint.DiagnosticQueue
	lastHealSeen map[string]string

	// Header controls
	lblTitle  uintptr
	lblStatus uintptr
	btnAdd    uintptr
	btnRefr   uintptr
	tabCtrl   uintptr

	// Tab 0: Printers
	lvPrinters  uintptr
	supplyStrip uintptr
	btnTestPage uintptr
	btnGoDirect uintptr
	btnInstQ    uintptr
	btnUninstQ  uintptr
	btnQuirks   uintptr
	btnRetrustP uintptr
	btnUnpair   uintptr
	tab0Ctrls   []uintptr

	// Tab 1: Direct Print
	lblDpPrinter   uintptr
	cbDpPrinter    uintptr
	lblDpFile      uintptr
	edDpFile       uintptr
	btnDpBrowse    uintptr
	lblDpColor     uintptr
	cbDpColor      uintptr
	lblDpDuplex    uintptr
	cbDpDuplex     uintptr
	lblDpNUp       uintptr
	cbDpNUp        uintptr
	chkDpBorders   uintptr
	lblDpOrder     uintptr
	cbDpOrder      uintptr
	lblDpMedia     uintptr
	cbDpMedia      uintptr
	lblDpOrient    uintptr
	cbDpOrient     uintptr
	lblDpScale     uintptr
	cbDpScale      uintptr
	lblDpQuality   uintptr
	cbDpQuality    uintptr
	lblDpRanges    uintptr
	edDpRanges     uintptr
	lblDpCopies    uintptr
	edDpCopies     uintptr
	chkDpCollate   uintptr
	btnDpPrint     uintptr
	previewBox     uintptr
	lblPreviewCap  uintptr
	tab1Ctrls      []uintptr
	dpPrinterIDs   []string
	suppressChange bool

	// Tab 2: Jobs
	lvJobs      uintptr
	btnJCancel  uintptr
	btnJRetry   uintptr
	btnJManualD uintptr
	btnJCert    uintptr
	btnJConfirm uintptr
	tab2Ctrls   []uintptr

	// Tab 3: Diagnostics
	lblDiagInfo  uintptr
	lvDiag       uintptr
	btnDiagScan  uintptr
	btnDiagSideQ uintptr
	tab3Ctrls    []uintptr

	activeModal *win32Modal
}

type win32Modal struct {
	app        *win32App
	hwnd       uintptr
	kind       string // "add" | "quirks"
	printerID  string
	candidates []webui.DiscoveredPrinter

	// Add Printer modal controls
	btnDiscover uintptr
	edIP        uintptr
	edPort      uintptr
	cbTransport uintptr
	btnProbe    uintptr
	lvCands     uintptr
	lblDetail   uintptr
	chkCreateQ  uintptr
	btnPair     uintptr
	btnClose    uintptr

	// Quirks modal controls
	chk100      uintptr
	chkBufLen   uintptr
	chkClose    uintptr
	chkIPP11    uintptr
	chkNoCJob   uintptr
	edWakeDelay uintptr
	cbSheetBack uintptr
	cbPrefPDL   uintptr
	btnQSave    uintptr
	btnQCancel  uintptr
}

func runWin32Loop(parentCtx context.Context, ctrl *Controller, cfg Config) error {
	// Lock this goroutine exclusively to one Windows GUI thread for the entire message loop.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	ctx, cancel := context.WithCancel(parentCtx)
	defer cancel()

	wapp := &win32App{
		ctx:          ctx,
		cancel:       cancel,
		ctrl:         ctrl,
		cfg:          cfg,
		dpi:          96,
		lastHealSeen: map[string]string{},
	}

	title := fmt.Sprintf("OpenPrinterDriver %s — Native Desktop Print Manager", cfg.AppVersion)
	cls16, _ := windows.UTF16PtrFromString(winClassMain)
	title16, _ := windows.UTF16PtrFromString(title)

	hwnd, _, callErr := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(cls16)),
		uintptr(unsafe.Pointer(title16)),
		wsOverlappedWindow|wsClipChildren,
		cwUseDefault, cwUseDefault,
		1040, 720,
		0, 0, hInstanceCache, 0,
	)
	if hwnd == 0 {
		return fmt.Errorf("nativeui: CreateWindowExW main window failed: %w", callErr)
	}
	wapp.hwnd = hwnd
	wapp.hIcon, _, _ = procLoadIconW.Call(0, idiApplication)

	wndMapMu.Lock()
	mainWndMap[hwnd] = wapp
	wndMapMu.Unlock()

	// Apply DPI scaling & Windows 11 Dark Mode titlebar.
	if procGetDpiForWindow.Find() == nil {
		if d, _, _ := procGetDpiForWindow.Call(hwnd); d >= 72 && d <= 480 {
			wapp.dpi = int(d)
		}
	}
	applyImmersiveDarkTitlebar(hwnd)

	wapp.fontNormal = createSegoeUIFont(wapp.dpi, 9, fwNormal)
	wapp.fontBold = createSegoeUIFont(wapp.dpi, 9, fwSemibold)
	wapp.fontTitle = createSegoeUIFont(wapp.dpi, 12, fwBold)

	// Resize main window to exact DPI-scaled 1040x720.
	_, _, _ = procMoveWindow.Call(hwnd, 80, 60, uintptr(scaleDPI(1040, wapp.dpi)), uintptr(scaleDPI(720, wapp.dpi)), 0)

	wapp.buildControls()
	wapp.layout()

	if !cfg.DisableTray {
		wapp.addTrayIcon()
	}

	if cfg.StartMinimized && wapp.trayAdded {
		_, _, _ = procShowWindow.Call(hwnd, swHide)
	} else {
		_, _, _ = procShowWindow.Call(hwnd, swShow)
		_, _, _ = procUpdateWindow.Call(hwnd)
	}

	// Start periodic 4s status refresh timer.
	_, _, _ = procSetTimer.Call(hwnd, timerRefreshID, 4000, 0)

	// Kick off initial async refresh + live preview + event subscription + ctx cancel watcher.
	wapp.triggerRefreshAsync()
	wapp.triggerPreviewAsync()
	go wapp.watchEventsLoop()
	go func() {
		<-ctx.Done()
		_, _, _ = procPostMessageW.Call(hwnd, wmAppQuit, 0, 0)
	}()

	var msg winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	wapp.cleanupResources()
	return nil
}

func (a *win32App) invoke(fn func()) {
	if fn == nil || a.hwnd == 0 {
		return
	}
	a.invMu.Lock()
	a.invQ = append(a.invQ, fn)
	a.invMu.Unlock()
	_, _, _ = procPostMessageW.Call(a.hwnd, wmAppInvoke, 0, 0)
}

func (a *win32App) drainInvokes() {
	for {
		a.invMu.Lock()
		if len(a.invQ) == 0 {
			a.invMu.Unlock()
			return
		}
		batch := a.invQ
		a.invQ = nil
		a.invMu.Unlock()
		for _, fn := range batch {
			fn()
		}
	}
}

func (a *win32App) watchEventsLoop() {
	_ = a.ctrl.WatchEvents(a.ctx, func(ev webui.Event) {
		switch ev.Type {
		case webui.EventToast:
			if raw, err := json.Marshal(ev.Data); err == nil {
				var tp webui.ToastPayload
				if json.Unmarshal(raw, &tp) == nil && tp.Title != "" {
					warn := tp.Level == "warning" || tp.Level == "error"
					a.invoke(func() {
						a.showTrayBalloon(tp.Title, tp.Message, warn)
					})
				}
			}
			a.triggerRefreshAsync()
		case webui.EventPrinter, webui.EventJob, webui.EventHealth:
			a.triggerRefreshAsync()
		}
	})
}

func (a *win32App) cleanupResources() {
	if a.trayAdded {
		a.removeTrayIcon()
	}
	for _, f := range []uintptr{a.fontNormal, a.fontBold, a.fontTitle} {
		if f != 0 {
			_, _, _ = procDeleteObject.Call(f)
		}
	}
	wndMapMu.Lock()
	delete(mainWndMap, a.hwnd)
	delete(prevWndMap, a.previewBox)
	delete(supplyWndMap, a.supplyStrip)
	wndMapMu.Unlock()
}

// --- Win32 Control Construction & Responsive Layout ---

func (a *win32App) createCtrl(className, text string, style, exStyle uint32, id uintptr, parent uintptr, font uintptr) uintptr {
	c16, _ := windows.UTF16PtrFromString(className)
	t16, _ := windows.UTF16PtrFromString(text)
	h, _, _ := procCreateWindowExW.Call(
		uintptr(exStyle),
		uintptr(unsafe.Pointer(c16)),
		uintptr(unsafe.Pointer(t16)),
		uintptr(style),
		0, 0, 10, 10,
		parent,
		id,
		hInstanceCache,
		0,
	)
	if h != 0 && font != 0 {
		_, _, _ = procSendMessageW.Call(h, wmSetFont, font, 1)
	}
	return h
}

func (a *win32App) buildControls() {
	// Header bar
	a.lblTitle = a.createCtrl("STATIC", "OpenPrinterDriver", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontTitle)
	a.lblStatus = a.createCtrl("STATIC", "Starting local print engine...", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.btnAdd = a.createCtrl("BUTTON", "+ Add Printer", wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, idBtnAddPrinter, a.hwnd, a.fontBold)
	a.btnRefr = a.createCtrl("BUTTON", "Refresh", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnRefresh, a.hwnd, a.fontNormal)

	// Main SysTabControl32
	a.tabCtrl = a.createCtrl("SysTabControl32", "", wsChild|wsVisible|wsTabStop|wsClipChildren, 0, idTabControl, a.hwnd, a.fontBold)
	for i, label := range []string{"Printers", "Direct Print", "Jobs", "OS Diagnostics"} {
		t16, _ := windows.UTF16PtrFromString(label)
		item := tcItemW{Mask: tcifText, PszText: t16}
		_, _, _ = procSendMessageW.Call(a.tabCtrl, tcmInsertItemW, uintptr(i), uintptr(unsafe.Pointer(&item)))
	}

	// --- Tab 0: Printers ---
	a.lvPrinters = a.createCtrl("SysListView32", "", wsChild|wsVisible|wsBorder|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways, wsExClientEdge, idPrintersList, a.hwnd, a.fontNormal)
	_, _, _ = procSendMessageW.Call(a.lvPrinters, lvmSetExtStyle, 0, lvsExFullRowSel|lvsExDoubleBuf)
	lvAddColumns(a.lvPrinters, a.dpi, []colSpec{
		{"Printer Name", 210},
		{"State", 150},
		{"Address", 190},
		{"Supplies / Ink", 190},
		{"OS Queue", 160},
		{"Tier", 110},
	})
	a.supplyStrip = a.createCtrl(winClassSupply, "", wsChild|wsVisible|wsBorder, 0, 0, a.hwnd, a.fontNormal)
	wndMapMu.Lock()
	supplyWndMap[a.supplyStrip] = a
	wndMapMu.Unlock()

	a.btnTestPage = a.createCtrl("BUTTON", "Print Test Page", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnTestPage, a.hwnd, a.fontBold)
	a.btnGoDirect = a.createCtrl("BUTTON", "Direct Print...", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnGoDirect, a.hwnd, a.fontNormal)
	a.btnInstQ = a.createCtrl("BUTTON", "Install OS Queue", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnInstQueue, a.hwnd, a.fontNormal)
	a.btnUninstQ = a.createCtrl("BUTTON", "Remove OS Queue", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnUninstQueue, a.hwnd, a.fontNormal)
	a.btnQuirks = a.createCtrl("BUTTON", "Quirks...", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnQuirks, a.hwnd, a.fontNormal)
	a.btnRetrustP = a.createCtrl("BUTTON", "Re-Trust Cert", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnRetrustP, a.hwnd, a.fontNormal)
	a.btnUnpair = a.createCtrl("BUTTON", "Unpair", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idBtnUnpair, a.hwnd, a.fontNormal)
	a.tab0Ctrls = []uintptr{a.lvPrinters, a.supplyStrip, a.btnTestPage, a.btnGoDirect, a.btnInstQ, a.btnUninstQ, a.btnQuirks, a.btnRetrustP, a.btnUnpair}

	// --- Tab 1: Direct Print ---
	a.lblDpPrinter = a.createCtrl("STATIC", "Target Printer:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontBold)
	a.cbDpPrinter = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpPrinter, a.hwnd, a.fontNormal)
	a.lblDpFile = a.createCtrl("STATIC", "Document File (PNG/JPG/PWG/TXT/PDF):", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontBold)
	a.edDpFile = a.createCtrl("EDIT", "", wsChild|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idDpFileEdit, a.hwnd, a.fontNormal)
	a.btnDpBrowse = a.createCtrl("BUTTON", "Browse...", wsChild|wsTabStop|bsPushButton, 0, idDpBrowse, a.hwnd, a.fontNormal)

	a.lblDpColor = a.createCtrl("STATIC", "Color / Dither:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpColor = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpColor, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpColor, []string{
		"Color (Full sRGB)",
		"Grayscale (8-bit)",
		"B&W Text (Threshold)",
		"B&W Photo (Floyd-Steinberg)",
		"B&W Dither (Ordered Bayer)",
	}, 0)

	a.lblDpDuplex = a.createCtrl("STATIC", "Duplex / Two-Sided:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpDuplex = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpDuplex, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpDuplex, []string{
		"One-Sided (Simplex)",
		"Two-Sided Long Edge (Book)",
		"Two-Sided Short Edge (Flip)",
		"Guided Manual Duplex (Long Edge)",
		"Guided Manual Duplex (Short Edge)",
	}, 0)

	a.lblDpNUp = a.createCtrl("STATIC", "Pages Per Sheet (N-up):", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpNUp = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpNUp, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpNUp, []string{"1 page/sheet", "2 pages/sheet", "4 pages/sheet", "6 pages/sheet", "9 pages/sheet", "16 pages/sheet"}, 0)
	a.chkDpBorders = a.createCtrl("BUTTON", "Draw N-up Cell Borders", wsChild|wsTabStop|bsAutoCheckBox, 0, idDpNUpBorder, a.hwnd, a.fontNormal)

	a.lblDpOrder = a.createCtrl("STATIC", "N-up Reading Order:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpOrder = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpNUpOrder, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpOrder, []string{"Left-to-Right, Top-Down", "Right-to-Left, Top-Down", "Top-Down, Left-to-Right", "Top-Down, Right-to-Left"}, 0)

	a.lblDpMedia = a.createCtrl("STATIC", "Paper Size:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpMedia = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpMedia, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpMedia, []string{"Letter", "A4", "Legal", "A5", "4x6"}, 0)

	a.lblDpOrient = a.createCtrl("STATIC", "Orientation:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpOrient = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpOrientation, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpOrient, []string{"Auto", "Portrait", "Landscape"}, 0)

	a.lblDpScale = a.createCtrl("STATIC", "Scaling:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpScale = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpScale, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpScale, []string{"Fit to Page", "Fill Page", "Actual Size"}, 0)

	a.lblDpQuality = a.createCtrl("STATIC", "Quality:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.cbDpQuality = a.createCtrl("COMBOBOX", "", wsChild|wsTabStop|wsVScroll|cbsDropDownList, 0, idDpQuality, a.hwnd, a.fontNormal)
	cbPopulate(a.cbDpQuality, []string{"Draft", "Normal", "High"}, 1)

	a.lblDpRanges = a.createCtrl("STATIC", "Page Ranges (e.g. 1-3,5):", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.edDpRanges = a.createCtrl("EDIT", "", wsChild|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idDpRanges, a.hwnd, a.fontNormal)

	a.lblDpCopies = a.createCtrl("STATIC", "Copies:", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.edDpCopies = a.createCtrl("EDIT", "1", wsChild|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idDpCopies, a.hwnd, a.fontNormal)
	a.chkDpCollate = a.createCtrl("BUTTON", "Collate Copies", wsChild|wsTabStop|bsAutoCheckBox, 0, idDpCollate, a.hwnd, a.fontNormal)
	_, _, _ = procSendMessageW.Call(a.chkDpCollate, bmSetCheck, bstChecked, 0)

	a.btnDpPrint = a.createCtrl("BUTTON", "Print Now", wsChild|wsTabStop|bsDefPushButton, 0, idDpPrintNow, a.hwnd, a.fontBold)
	a.previewBox = a.createCtrl(winClassPreview, "", wsChild|wsBorder, 0, 0, a.hwnd, a.fontNormal)
	wndMapMu.Lock()
	prevWndMap[a.previewBox] = a
	wndMapMu.Unlock()
	a.lblPreviewCap = a.createCtrl("STATIC", "Live Raster Preview (1-up · Letter · Color)", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)

	a.tab1Ctrls = []uintptr{
		a.lblDpPrinter, a.cbDpPrinter, a.lblDpFile, a.edDpFile, a.btnDpBrowse,
		a.lblDpColor, a.cbDpColor, a.lblDpDuplex, a.cbDpDuplex,
		a.lblDpNUp, a.cbDpNUp, a.chkDpBorders, a.lblDpOrder, a.cbDpOrder,
		a.lblDpMedia, a.cbDpMedia, a.lblDpOrient, a.cbDpOrient,
		a.lblDpScale, a.cbDpScale, a.lblDpQuality, a.cbDpQuality,
		a.lblDpRanges, a.edDpRanges, a.lblDpCopies, a.edDpCopies, a.chkDpCollate,
		a.btnDpPrint, a.previewBox, a.lblPreviewCap,
	}

	// --- Tab 2: Jobs ---
	a.lvJobs = a.createCtrl("SysListView32", "", wsChild|wsBorder|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways, wsExClientEdge, idJobsList, a.hwnd, a.fontNormal)
	_, _, _ = procSendMessageW.Call(a.lvJobs, lvmSetExtStyle, 0, lvsExFullRowSel|lvsExDoubleBuf)
	lvAddColumns(a.lvJobs, a.dpi, []colSpec{
		{"Job ID", 100},
		{"Document", 220},
		{"Printer", 180},
		{"State", 160},
		{"Progress", 100},
		{"Details / Action Needed", 250},
	})
	a.btnJCancel = a.createCtrl("BUTTON", "Cancel Job", wsChild|wsTabStop|bsPushButton, 0, idBtnJobCancel, a.hwnd, a.fontNormal)
	a.btnJRetry = a.createCtrl("BUTTON", "Retry Now", wsChild|wsTabStop|bsPushButton, 0, idBtnJobRetry, a.hwnd, a.fontNormal)
	a.btnJManualD = a.createCtrl("BUTTON", "Continue Manual Duplex Pass 2...", wsChild|wsTabStop|bsDefPushButton, 0, idBtnJobManualDup, a.hwnd, a.fontBold)
	a.btnJCert = a.createCtrl("BUTTON", "Review Changed Cert & Re-Trust...", wsChild|wsTabStop|bsPushButton, 0, idBtnJobCert, a.hwnd, a.fontNormal)
	a.btnJConfirm = a.createCtrl("BUTTON", "Confirm Retry", wsChild|wsTabStop|bsPushButton, 0, idBtnJobConfirm, a.hwnd, a.fontNormal)
	a.tab2Ctrls = []uintptr{a.lvJobs, a.btnJCancel, a.btnJRetry, a.btnJManualD, a.btnJCert, a.btnJConfirm}

	// --- Tab 3: OS Diagnostics ---
	a.lblDiagInfo = a.createCtrl("STATIC", "Read-only Windows print queue diagnostics (OpenPrinterDriver never modifies existing vendor queues).", wsChild|ssLeft|ssNoPrefix, 0, 0, a.hwnd, a.fontNormal)
	a.lvDiag = a.createCtrl("SysListView32", "", wsChild|wsBorder|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways, wsExClientEdge, idDiagList, a.hwnd, a.fontNormal)
	_, _, _ = procSendMessageW.Call(a.lvDiag, lvmSetExtStyle, 0, lvsExFullRowSel|lvsExDoubleBuf)
	lvAddColumns(a.lvDiag, a.dpi, []colSpec{
		{"OS Queue Name", 230},
		{"Driver", 190},
		{"Port", 150},
		{"Status", 120},
		{"Health & Recommendation", 320},
	})
	a.btnDiagScan = a.createCtrl("BUTTON", "Scan OS Queues", wsChild|wsTabStop|bsPushButton, 0, idBtnDiagScan, a.hwnd, a.fontBold)
	a.btnDiagSideQ = a.createCtrl("BUTTON", "Create Safe Side-by-Side Queue", wsChild|wsTabStop|bsPushButton, 0, idBtnDiagCreate, a.hwnd, a.fontNormal)
	a.tab3Ctrls = []uintptr{a.lblDiagInfo, a.lvDiag, a.btnDiagScan, a.btnDiagSideQ}

	a.switchTab(0)
}

func (a *win32App) switchTab(idx int) {
	if idx < 0 || idx > 3 {
		idx = 0
	}
	a.activeTab = idx
	_, _, _ = procSendMessageW.Call(a.tabCtrl, tcmSetCurSel, uintptr(idx), 0)

	groups := [][]uintptr{a.tab0Ctrls, a.tab1Ctrls, a.tab2Ctrls, a.tab3Ctrls}
	for gIdx, ctrls := range groups {
		cmd := uintptr(swHide)
		if gIdx == idx {
			cmd = swShow
		}
		for _, h := range ctrls {
			_, _, _ = procShowWindow.Call(h, cmd)
		}
	}
	if idx == 3 && len(a.diagQueues) == 0 {
		a.triggerDiagnosticsAsync()
	}
	if idx == 1 {
		a.triggerPreviewAsync()
	}
	a.layout()
}

func (a *win32App) layout() {
	var rc winRect
	_, _, _ = procGetClientRect.Call(a.hwnd, uintptr(unsafe.Pointer(&rc)))
	w := int(rc.Right - rc.Left)
	h := int(rc.Bottom - rc.Top)
	if w < 300 || h < 240 {
		return
	}
	s := func(v int) int { return scaleDPI(v, a.dpi) }
	pad := s(12)
	btnH := s(30)

	// Header
	headerH := s(48)
	moveCtrl(a.lblTitle, pad, s(8), s(210), s(28))
	addW := s(130)
	refW := s(84)
	moveCtrl(a.btnRefr, w-pad-refW, s(9), refW, btnH)
	moveCtrl(a.btnAdd, w-pad-refW-s(8)-addW, s(9), addW, btnH)
	statusX := pad + s(216)
	statusW := maxInt(100, (w-pad-refW-s(8)-addW)-statusX-s(8))
	moveCtrl(a.lblStatus, statusX, s(14), statusW, s(22))

	// Tab control frame
	tabY := headerH
	tabH := maxInt(160, h-tabY-pad)
	moveCtrl(a.tabCtrl, pad, tabY, w-2*pad, tabH)

	// Inner page area inside SysTabControl32
	ix := pad + s(12)
	iy := tabY + s(34)
	iw := w - 2*pad - s(24)
	ih := tabH - s(46)

	switch a.activeTab {
	case 0: // Printers
		stripH := s(64)
		listH := maxInt(120, ih-stripH-btnH-s(20))
		moveCtrl(a.lvPrinters, ix, iy, iw, listH)
		moveCtrl(a.supplyStrip, ix, iy+listH+s(8), iw, stripH)
		by := iy + listH + stripH + s(16)
		bx := ix
		for _, spec := range []struct {
			h uintptr
			w int
		}{
			{a.btnTestPage, s(124)},
			{a.btnGoDirect, s(106)},
			{a.btnInstQ, s(124)},
			{a.btnUninstQ, s(132)},
			{a.btnQuirks, s(84)},
			{a.btnRetrustP, s(106)},
			{a.btnUnpair, s(76)},
		} {
			moveCtrl(spec.h, bx, by, spec.w, btnH)
			bx += spec.w + s(8)
		}

	case 1: // Direct Print
		leftW := minInt(s(490), maxInt(s(360), iw*54/100))
		rightX := ix + leftW + s(16)
		rightW := maxInt(s(220), iw-leftW-s(16))

		rowY := iy
		rowH := s(24)
		gap := s(8)
		lblW := s(156)
		fldX := ix + lblW + s(6)
		fldW := maxInt(s(140), leftW-lblW-s(6))
		dropH := s(180)

		moveCtrl(a.lblDpPrinter, ix, rowY+s(3), lblW, rowH)
		moveCtrl(a.cbDpPrinter, fldX, rowY, fldW, dropH)
		rowY += rowH + gap

		moveCtrl(a.lblDpFile, ix, rowY, leftW, s(18))
		rowY += s(20)
		brW := s(86)
		moveCtrl(a.edDpFile, ix, rowY, leftW-brW-s(6), rowH)
		moveCtrl(a.btnDpBrowse, ix+leftW-brW, rowY-s(1), brW, rowH+s(2))
		rowY += rowH + gap + s(4)

		placeRow := func(lbl, ctrl uintptr, ctrlH int) {
			moveCtrl(lbl, ix, rowY+s(3), lblW, rowH)
			moveCtrl(ctrl, fldX, rowY, fldW, ctrlH)
			rowY += rowH + gap
		}
		placeRow(a.lblDpColor, a.cbDpColor, dropH)
		placeRow(a.lblDpDuplex, a.cbDpDuplex, dropH)

		// N-up + Borders checkbox side-by-side
		moveCtrl(a.lblDpNUp, ix, rowY+s(3), lblW, rowH)
		nupW := s(128)
		moveCtrl(a.cbDpNUp, fldX, rowY, nupW, dropH)
		moveCtrl(a.chkDpBorders, fldX+nupW+s(10), rowY+s(2), maxInt(s(120), fldW-nupW-s(10)), rowH)
		rowY += rowH + gap

		placeRow(a.lblDpOrder, a.cbDpOrder, dropH)

		// Media + Orientation
		moveCtrl(a.lblDpMedia, ix, rowY+s(3), lblW, rowH)
		halfW := (fldW - s(8)) / 2
		moveCtrl(a.cbDpMedia, fldX, rowY, halfW, dropH)
		moveCtrl(a.cbDpOrient, fldX+halfW+s(8), rowY, fldW-halfW-s(8), dropH)
		moveCtrl(a.lblDpOrient, 0, 0, 0, 0)
		rowY += rowH + gap

		// Scaling + Quality
		moveCtrl(a.lblDpScale, ix, rowY+s(3), lblW, rowH)
		moveCtrl(a.cbDpScale, fldX, rowY, halfW, dropH)
		moveCtrl(a.cbDpQuality, fldX+halfW+s(8), rowY, fldW-halfW-s(8), dropH)
		moveCtrl(a.lblDpQuality, 0, 0, 0, 0)
		rowY += rowH + gap

		placeRow(a.lblDpRanges, a.edDpRanges, rowH)

		// Copies + Collate
		moveCtrl(a.lblDpCopies, ix, rowY+s(3), lblW, rowH)
		moveCtrl(a.edDpCopies, fldX, rowY, s(70), rowH)
		moveCtrl(a.chkDpCollate, fldX+s(82), rowY+s(2), s(140), rowH)
		rowY += rowH + gap + s(6)

		moveCtrl(a.btnDpPrint, ix, rowY, s(160), s(34))

		// Right-hand Live Preview Box
		capH := s(22)
		prevH := maxInt(s(220), ih-capH-s(8))
		moveCtrl(a.previewBox, rightX, iy, rightW, prevH)
		moveCtrl(a.lblPreviewCap, rightX, iy+prevH+s(4), rightW, capH)

	case 2: // Jobs
		listH := maxInt(140, ih-btnH-s(12))
		moveCtrl(a.lvJobs, ix, iy, iw, listH)
		by := iy + listH + s(10)
		bx := ix
		for _, spec := range []struct {
			h uintptr
			w int
		}{
			{a.btnJCancel, s(104)},
			{a.btnJRetry, s(96)},
			{a.btnJManualD, s(216)},
			{a.btnJCert, s(224)},
			{a.btnJConfirm, s(112)},
		} {
			moveCtrl(spec.h, bx, by, spec.w, btnH)
			bx += spec.w + s(8)
		}

	case 3: // OS Diagnostics
		infoH := s(24)
		listH := maxInt(140, ih-infoH-btnH-s(18))
		moveCtrl(a.lblDiagInfo, ix, iy, iw, infoH)
		moveCtrl(a.lvDiag, ix, iy+infoH+s(6), iw, listH)
		by := iy + infoH + listH + s(14)
		moveCtrl(a.btnDiagScan, ix, by, s(140), btnH)
		moveCtrl(a.btnDiagSideQ, ix+s(148), by, s(220), btnH)
	}
}

// --- Async Controller Actions & UI State Binding ---

func (a *win32App) triggerRefreshAsync() {
	go func() {
		ctx, cancel := context.WithTimeout(a.ctx, 8*time.Second)
		defer cancel()
		_ = a.ctrl.RefreshAll(ctx)
		snap := a.ctrl.Snapshot()
		a.invoke(func() { a.applySnapshot(snap) })
	}()
}

func (a *win32App) triggerDiagnosticsAsync() {
	go func() {
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Second)
		defer cancel()
		rep, err := a.ctrl.RefreshDiagnostics(ctx)
		a.invoke(func() {
			if err != nil {
				setWinText(a.lblDiagInfo, fmt.Sprintf("Diagnostics error: %v", err))
				return
			}
			a.applyDiagnostics(rep)
		})
	}()
}

func (a *win32App) triggerPreviewAsync() {
	opts, filePath := a.readDirectPrintForm()
	w := DefaultPreviewWidth
	h := DefaultPreviewHeight
	if a.previewBox != 0 {
		var rc winRect
		_, _, _ = procGetClientRect.Call(a.previewBox, uintptr(unsafe.Pointer(&rc)))
		if int(rc.Right-rc.Left) > 40 {
			w = int(rc.Right - rc.Left)
		}
		if int(rc.Bottom-rc.Top) > 40 {
			h = int(rc.Bottom - rc.Top)
		}
	}
	go func() {
		img := a.ctrl.RenderPreviewImage(filePath, opts, w, h)
		bmp := NRGBAtoPreviewBitmap(img)
		capText := fmt.Sprintf("Live Preview: %d-up · %s · %s (%s) · %s",
			maxInt(1, opts.NUp), opts.Media, opts.ColorMode, opts.DitherMode, opts.Duplex)
		a.previewMu.Lock()
		a.previewBmp = bmp
		a.previewInfo = capText
		a.previewMu.Unlock()
		a.invoke(func() {
			setWinText(a.lblPreviewCap, capText)
			if a.previewBox != 0 {
				_, _, _ = procInvalidateRect.Call(a.previewBox, 0, 1)
			}
		})
	}()
}

func (a *win32App) applySnapshot(snap Snapshot) {
	// Top status badge + tray tooltip
	readyCount := 0
	for _, p := range snap.Printers {
		if p.Health.State == webui.StateReady || p.Health.State == webui.StateSleeping {
			readyCount++
		}
		if notice := FormatAutoHealNotice(p); notice != "" && a.lastHealSeen[p.ID] != notice {
			a.lastHealSeen[p.ID] = notice
			a.showTrayBalloon("Printer IP Auto-Healed", notice, false)
		}
		if p.Health.State == webui.StateAttention {
			key := "attn:" + p.Health.Summary
			if a.lastHealSeen[p.ID] != key {
				a.lastHealSeen[p.ID] = key
				a.showTrayBalloon("Printer Needs Attention", fmt.Sprintf("%s: %s", p.DisplayName, p.Health.Summary), true)
			}
		}
	}

	status := fmt.Sprintf("%s · IPP :%d · %d printer(s) · %d active job(s)",
		strings.ToUpper(safeStatus(snap.Health.Status)),
		snap.IPPPort,
		len(snap.Printers),
		snap.Health.ActiveJobs)
	if snap.DaemonAddr != "" {
		status += " · Local IPC"
	}
	setWinText(a.lblStatus, status)
	a.updateTrayTooltip(fmt.Sprintf("OpenPrinterDriver — %d/%d printers ready", readyCount, len(snap.Printers)))

	// Update Printers ListView preserving selection
	prevSel := lvSelectedIndex(a.lvPrinters)
	a.printers = snap.Printers
	_, _, _ = procSendMessageW.Call(a.lvPrinters, lvmDeleteAll, 0, 0)
	for i, p := range snap.Printers {
		qText := "Direct Print Only"
		if p.OSQueueActive {
			qText = p.OSQueueName
		}
		lvInsertRow(a.lvPrinters, i, []string{
			p.DisplayName,
			FormatPrinterState(p.Health.State),
			FormatPrinterAddress(p),
			FormatSuppliesSummary(p.Health.Supplies),
			qText,
			p.TierLabel,
		})
	}
	if prevSel >= 0 && prevSel < len(a.printers) {
		lvSelectRow(a.lvPrinters, prevSel)
	} else if len(a.printers) > 0 {
		lvSelectRow(a.lvPrinters, 0)
	}
	_, _, _ = procInvalidateRect.Call(a.supplyStrip, 0, 1)

	// Sync Direct Print target printer combo preserving choice
	curPID := a.selectedDirectPrinterID()
	a.suppressChange = true
	a.dpPrinterIDs = make([]string, len(snap.Printers))
	names := make([]string, len(snap.Printers))
	selIdx := 0
	for i, p := range snap.Printers {
		a.dpPrinterIDs[i] = p.ID
		names[i] = fmt.Sprintf("%s (%s)", p.DisplayName, FormatPrinterState(p.Health.State))
		if p.ID == curPID {
			selIdx = i
		}
	}
	cbPopulate(a.cbDpPrinter, names, selIdx)
	a.suppressChange = false

	// Update Jobs ListView
	prevJob := lvSelectedIndex(a.lvJobs)
	a.jobs = snap.Jobs
	_, _, _ = procSendMessageW.Call(a.lvJobs, lvmDeleteAll, 0, 0)
	for i, j := range snap.Jobs {
		prog := fmt.Sprintf("%d%%", j.ProgressPct)
		if j.PagesTotal > 0 {
			prog = fmt.Sprintf("%d/%d (%d%%)", j.PagesDone, j.PagesTotal, j.ProgressPct)
		}
		msg := j.StateMessage
		if j.ManualDuplex != nil && j.ManualDuplex.WaitingForPass2 {
			msg = "PASS 1 DONE — Click 'Continue Manual Duplex Pass 2...'"
		} else if j.CertMismatch != nil {
			msg = "CERT CHANGED — Click 'Review Changed Cert & Re-Trust...'"
		} else if j.Error != nil && j.Error.Message != "" {
			msg = j.Error.Message
		}
		lvInsertRow(a.lvJobs, i, []string{j.ID, j.DocumentName, j.PrinterName, j.State, prog, msg})
	}
	if prevJob >= 0 && prevJob < len(a.jobs) {
		lvSelectRow(a.lvJobs, prevJob)
	} else if len(a.jobs) > 0 {
		lvSelectRow(a.lvJobs, 0)
	}
}

func (a *win32App) applyDiagnostics(rep *osprint.DiagnosticReport) {
	if rep == nil {
		return
	}
	info := fmt.Sprintf("Platform: %s/%s · WPP Active: %v · RequireIPPS: %v · Queues: %d",
		rep.Platform.OS, rep.Platform.Arch, rep.Platform.WPPActive, rep.Platform.RequireIPPS, len(rep.Queues))
	if len(rep.Warnings) > 0 {
		info += " · " + strings.Join(rep.Warnings, "; ")
	}
	setWinText(a.lblDiagInfo, info)

	a.diagQueues = rep.Queues
	_, _, _ = procSendMessageW.Call(a.lvDiag, lvmDeleteAll, 0, 0)
	for i, q := range rep.Queues {
		note := q.Recommendation
		if q.IsWSD {
			note = "[BRITTLE WSD PORT] " + note
		} else if q.IsOwned {
			note = "[OpenPrinterDriver Managed] " + note
		}
		lvInsertRow(a.lvDiag, i, []string{q.Name, q.Driver, q.Port, q.Status, note})
	}
}

func (a *win32App) selectedPrinter() (webui.PrinterView, bool) {
	idx := lvSelectedIndex(a.lvPrinters)
	if idx < 0 || idx >= len(a.printers) {
		return webui.PrinterView{}, false
	}
	return a.printers[idx], true
}

func (a *win32App) selectedJob() (webui.JobView, bool) {
	idx := lvSelectedIndex(a.lvJobs)
	if idx < 0 || idx >= len(a.jobs) {
		return webui.JobView{}, false
	}
	return a.jobs[idx], true
}

func (a *win32App) selectedDirectPrinterID() string {
	idx := cbCurSel(a.cbDpPrinter)
	if idx < 0 || idx >= len(a.dpPrinterIDs) {
		return ""
	}
	return a.dpPrinterIDs[idx]
}

func (a *win32App) readDirectPrintForm() (webui.PrintOptions, string) {
	opts := DefaultPrintOptions()
	switch cbCurSel(a.cbDpColor) {
	case 1:
		opts.ColorMode = raster.ColorModeGrayscale
	case 2:
		opts.ColorMode = raster.ColorModeBiLevel
		opts.DitherMode = raster.DitherThreshold
	case 3:
		opts.ColorMode = raster.ColorModeBiLevel
		opts.DitherMode = raster.DitherFloydSteinberg
	case 4:
		opts.ColorMode = raster.ColorModeBiLevel
		opts.DitherMode = raster.DitherOrderedBayer
	default:
		opts.ColorMode = raster.ColorModeColor
	}

	switch cbCurSel(a.cbDpDuplex) {
	case 1:
		opts.Duplex = raster.DuplexLongEdge
	case 2:
		opts.Duplex = raster.DuplexShortEdge
	case 3:
		opts.Duplex = raster.DuplexManualLongEdge
	case 4:
		opts.Duplex = raster.DuplexManualShortEdge
	default:
		opts.Duplex = raster.DuplexSimplex
	}

	nups := []int{1, 2, 4, 6, 9, 16}
	if i := cbCurSel(a.cbDpNUp); i >= 0 && i < len(nups) {
		opts.NUp = nups[i]
	}
	opts.NUpBorder = isChecked(a.chkDpBorders)

	orders := []raster.NUpOrder{raster.OrderLRTD, raster.OrderRLTD, raster.OrderTDLR, raster.OrderTDRL}
	if i := cbCurSel(a.cbDpOrder); i >= 0 && i < len(orders) {
		opts.NUpOrder = orders[i]
	}

	medias := []string{"Letter", "A4", "Legal", "A5", "4x6"}
	if i := cbCurSel(a.cbDpMedia); i >= 0 && i < len(medias) {
		opts.Media = medias[i]
	}

	orients := []string{raster.OrientationAuto, raster.OrientationPortrait, raster.OrientationLandscape}
	if i := cbCurSel(a.cbDpOrient); i >= 0 && i < len(orients) {
		opts.Orientation = orients[i]
	}

	scales := []raster.ScaleMode{raster.ScaleFit, raster.ScaleFill, raster.ScaleActual}
	if i := cbCurSel(a.cbDpScale); i >= 0 && i < len(scales) {
		opts.ScaleMode = scales[i]
	}

	quals := []int{3, 4, 5}
	if i := cbCurSel(a.cbDpQuality); i >= 0 && i < len(quals) {
		opts.Quality = quals[i]
	}

	opts.PageRanges = strings.TrimSpace(getWinText(a.edDpRanges))
	if c, err := strconv.Atoi(strings.TrimSpace(getWinText(a.edDpCopies))); err == nil && c > 0 {
		opts.Copies = c
	}
	opts.Collate = isChecked(a.chkDpCollate)
	return opts, strings.TrimSpace(getWinText(a.edDpFile))
}

// --- Native File Picker (comdlg32 GetOpenFileNameW) ---

func (a *win32App) browseDocumentFile() {
	// Double-NUL terminated UTF-16 filter string.
	filterUTF16 := utf16Filter(
		"Printable Documents (*.png;*.jpg;*.pwg;*.urf;*.txt;*.pdf)", "*.png;*.jpg;*.jpeg;*.pwg;*.urf;*.txt;*.pdf",
		"All Files (*.*)", "*.*",
	)
	fileBuf := make([]uint16, 4096)
	title16, _ := windows.UTF16PtrFromString("Select Document to Print")

	ofn := openFileNameW{
		LStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		HwndOwner:   a.hwnd,
		LpstrFilter: &filterUTF16[0],
		LpstrFile:   &fileBuf[0],
		NMaxFile:    uint32(len(fileBuf)),
		LpstrTitle:  title16,
		Flags:       ofnFileMustExist | ofnPathMustExist | ofnHideReadOnly | ofnNoChangeDir,
	}
	r, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if r != 0 {
		chosen := windows.UTF16ToString(fileBuf)
		setWinText(a.edDpFile, chosen)
		a.triggerPreviewAsync()
	}
}

func utf16Filter(pairs ...string) []uint16 {
	var out []uint16
	for _, s := range pairs {
		u, _ := windows.UTF16FromString(s)
		out = append(out, u...) // includes single NUL terminator
	}
	out = append(out, 0) // final double NUL
	return out
}

// --- Command Handlers ---

func (a *win32App) onCommand(ctrlID, notifyCode uintptr) {
	switch ctrlID {
	case idBtnAddPrinter, idTrayDiscover:
		a.showWindowAndFocus()
		a.openAddPrinterModal()
	case idBtnRefresh:
		a.triggerRefreshAsync()

	case idBtnTestPage, idTrayTestPage:
		p, ok := a.selectedPrinter()
		if !ok && len(a.printers) > 0 {
			p = a.printers[0]
			ok = true
		}
		if !ok {
			a.msgBox("Print Test Page", "No paired printer is selected. Click '+ Add Printer' first.", mbOK|mbIconInformation)
			return
		}
		go func(id, name string) {
			j, err := a.ctrl.PrintTestPage(a.ctx, id)
			a.invoke(func() {
				if err != nil {
					a.msgBox("Print Test Page Failed", err.Error(), mbOK|mbIconError)
					return
				}
				a.showTrayBalloon("Test Page Queued", fmt.Sprintf("Queued test page %s on %s", j.ID, name), false)
				a.triggerRefreshAsync()
			})
		}(p.ID, p.DisplayName)

	case idBtnGoDirect:
		if p, ok := a.selectedPrinter(); ok {
			for i, pid := range a.dpPrinterIDs {
				if pid == p.ID {
					_, _, _ = procSendMessageW.Call(a.cbDpPrinter, cbSetCurSel, uintptr(i), 0)
					break
				}
			}
		}
		a.switchTab(1)

	case idBtnInstQueue, idBtnDiagCreate:
		p, ok := a.selectedPrinter()
		if !ok && len(a.printers) > 0 {
			p = a.printers[0]
			ok = true
		}
		if !ok {
			a.msgBox("Install OS Queue", "Pair a printer first before creating a side-by-side OS print queue.", mbOK|mbIconInformation)
			return
		}
		go func(id, name string) {
			_, _, err := a.ctrl.InstallOSQueue(a.ctx, id, "")
			a.invoke(func() {
				if err != nil {
					a.msgBox("Install OS Print Queue", err.Error(), mbOK|mbIconWarning)
					return
				}
				a.msgBox("OS Print Queue Ready", fmt.Sprintf("Created safe side-by-side OS print queue for %s.\nExisting vendor queues were untouched.", name), mbOK|mbIconInformation)
				a.triggerRefreshAsync()
				a.triggerDiagnosticsAsync()
			})
		}(p.ID, p.DisplayName)

	case idBtnUninstQueue:
		p, ok := a.selectedPrinter()
		if !ok {
			a.msgBox("Remove OS Queue", "Select a printer first.", mbOK|mbIconInformation)
			return
		}
		go func(id string) {
			_, _, err := a.ctrl.UninstallOSQueue(a.ctx, id)
			a.invoke(func() {
				if err != nil {
					a.msgBox("Remove OS Print Queue", err.Error(), mbOK|mbIconWarning)
					return
				}
				a.triggerRefreshAsync()
				a.triggerDiagnosticsAsync()
			})
		}(p.ID)

	case idBtnQuirks:
		p, ok := a.selectedPrinter()
		if !ok {
			a.msgBox("Printer Quirks", "Select a paired printer first.", mbOK|mbIconInformation)
			return
		}
		a.openQuirksModal(p)

	case idBtnRetrustP:
		p, ok := a.selectedPrinter()
		if !ok {
			a.msgBox("Re-Trust Certificate", "Select a paired printer first.", mbOK|mbIconInformation)
			return
		}
		newSPKI := p.PendingSPKI
		if newSPKI == "" {
			newSPKI = p.Health.NewSPKI
		}
		a.promptRetrustCert(p.ID, p.DisplayName, p.PinnedSPKI, newSPKI, FormatPrinterAddress(p))

	case idBtnUnpair:
		p, ok := a.selectedPrinter()
		if !ok {
			return
		}
		if a.msgBox("Unpair Printer", fmt.Sprintf("Unpair %q from OpenPrinterDriver?", p.DisplayName), mbYesNo|mbIconWarning) != idYes {
			return
		}
		go func(id string) {
			err := a.ctrl.UnpairPrinter(a.ctx, id)
			a.invoke(func() {
				if err != nil {
					a.msgBox("Unpair Failed", err.Error(), mbOK|mbIconError)
					return
				}
				a.triggerRefreshAsync()
			})
		}(p.ID)

	// Direct Print controls
	case idDpBrowse:
		a.browseDocumentFile()
	case idDpPrintNow:
		pid := a.selectedDirectPrinterID()
		opts, filePath := a.readDirectPrintForm()
		go func() {
			j, err := a.ctrl.SubmitDirectPrintFile(a.ctx, pid, filePath, opts)
			a.invoke(func() {
				if err != nil {
					a.msgBox("Direct Print Failed", err.Error(), mbOK|mbIconError)
					return
				}
				a.switchTab(2)
				a.triggerRefreshAsync()
				if j.ManualDuplex != nil && j.ManualDuplex.WaitingForPass2 {
					a.promptManualDuplex(*j)
				}
			})
		}()
	case idDpColor, idDpDuplex, idDpNUp, idDpNUpOrder, idDpMedia, idDpOrientation, idDpScale, idDpQuality:
		if !a.suppressChange && notifyCode == cbnSelChange {
			a.triggerPreviewAsync()
		}
	case idDpNUpBorder, idDpCollate:
		if notifyCode == bnClicked {
			a.triggerPreviewAsync()
		}
	case idDpFileEdit, idDpRanges:
		if !a.suppressChange && notifyCode == enChange {
			a.triggerPreviewAsync()
		}

	// Jobs tab actions
	case idBtnJobCancel:
		if j, ok := a.selectedJob(); ok {
			go func(id string) {
				_, err := a.ctrl.CancelJob(a.ctx, id)
				a.invoke(func() {
					if err != nil {
						a.msgBox("Cancel Job Failed", err.Error(), mbOK|mbIconError)
					}
					a.triggerRefreshAsync()
				})
			}(j.ID)
		}
	case idBtnJobRetry:
		if j, ok := a.selectedJob(); ok {
			go func(id string) {
				_, err := a.ctrl.RetryJob(a.ctx, id)
				a.invoke(func() {
					if err != nil {
						a.msgBox("Retry Job Failed", err.Error(), mbOK|mbIconError)
					}
					a.triggerRefreshAsync()
				})
			}(j.ID)
		}
	case idBtnJobManualDup:
		if j, ok := a.selectedJob(); ok {
			a.promptManualDuplex(j)
		}
	case idBtnJobCert:
		if j, ok := a.selectedJob(); ok {
			var oldS, newS, host string
			if j.CertMismatch != nil {
				oldS, newS, host = j.CertMismatch.OldSPKI, j.CertMismatch.NewSPKI, j.CertMismatch.Host
			}
			a.promptRetrustCert(j.PrinterID, j.PrinterName, oldS, newS, host)
		}
	case idBtnJobConfirm:
		if j, ok := a.selectedJob(); ok {
			if a.msgBox("Confirm Retry", fmt.Sprintf("Job %q had an uncertain printer transmission.\nConfirm you want to resend it (may print a duplicate if already received)?", j.DocumentName), mbYesNo|mbIconWarning) == idYes {
				go func(id string) {
					_, err := a.ctrl.ConfirmRetryJob(a.ctx, id)
					a.invoke(func() {
						if err != nil {
							a.msgBox("Confirm Retry Failed", err.Error(), mbOK|mbIconError)
						}
						a.triggerRefreshAsync()
					})
				}(j.ID)
			}
		}

	// Diagnostics
	case idBtnDiagScan:
		a.triggerDiagnosticsAsync()

	// Tray actions
	case idTrayOpen:
		a.showWindowAndFocus()
	case idTrayExit:
		a.cancel()
		_, _, _ = procDestroyWindow.Call(a.hwnd)
	}
}

func (a *win32App) promptManualDuplex(job webui.JobView) {
	title, body := ManualDuplexPrompt(job)
	if a.msgBox(title, body+"\n\nClick OK once the flipped stack is loaded to start Pass 2.", mbOKCancel|mbIconInformation) != idOK {
		return
	}
	go func(id string) {
		_, err := a.ctrl.ResumeManualDuplex(a.ctx, id)
		a.invoke(func() {
			if err != nil {
				a.msgBox("Manual Duplex Pass 2 Failed", err.Error(), mbOK|mbIconError)
			}
			a.triggerRefreshAsync()
		})
	}(job.ID)
}

func (a *win32App) promptRetrustCert(printerID, printerName, oldSPKI, newSPKI, host string) {
	if strings.TrimSpace(newSPKI) == "" {
		a.msgBox("Certificate Status", fmt.Sprintf("No pending IPPS certificate change is recorded for %q.\nPinned SPKI: %s", printerName, oldSPKI), mbOK|mbIconInformation)
		return
	}
	title, body := CertMismatchPrompt(printerName, oldSPKI, newSPKI, host)
	if a.msgBox(title, body+"\n\nClick YES to Re-Trust the new SPKI fingerprint and resume printing.", mbYesNo|mbIconWarning) != idYes {
		return
	}
	go func() {
		_, err := a.ctrl.RetrustPrinter(a.ctx, printerID, webui.RetrustRequest{
			ExpectedOldSPKI: oldSPKI,
			NewSPKI:         newSPKI,
			Confirm:         true,
		})
		a.invoke(func() {
			if err != nil {
				a.msgBox("Re-Trust Failed", err.Error(), mbOK|mbIconError)
				return
			}
			a.msgBox("Certificate Re-Trusted", "Pinned the new IPPS SPKI fingerprint and resumed printing.", mbOK|mbIconInformation)
			a.triggerRefreshAsync()
		})
	}()
}

// --- Native Modal Dialogs (Add Printer & Quirks Editor) ---

func (a *win32App) openAddPrinterModal() {
	if a.activeModal != nil {
		_, _, _ = procSetForegroundWindow.Call(a.activeModal.hwnd)
		return
	}
	s := func(v int) int { return scaleDPI(v, a.dpi) }
	cls16, _ := windows.UTF16PtrFromString(winClassModal)
	title16, _ := windows.UTF16PtrFromString("Add Printer — Explicit Discovery & Manual IP Probe")
	hwnd, _, _ := procCreateWindowExW.Call(
		wsExDlgModalFrame,
		uintptr(unsafe.Pointer(cls16)),
		uintptr(unsafe.Pointer(title16)),
		wsPopupWindow|wsCaption|wsSysMenu|wsVisible,
		140, 110, uintptr(s(760)), uintptr(s(500)),
		a.hwnd, 0, hInstanceCache, 0,
	)
	if hwnd == 0 {
		return
	}
	applyImmersiveDarkTitlebar(hwnd)
	_, _, _ = procEnableWindow.Call(a.hwnd, 0)

	m := &win32Modal{app: a, hwnd: hwnd, kind: "add"}
	a.activeModal = m
	wndMapMu.Lock()
	modalWndMap[hwnd] = m
	wndMapMu.Unlock()

	pad := s(12)
	m.btnDiscover = a.createCtrl("BUTTON", "Discover LAN Printers", wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, idAddDiscoverBtn, hwnd, a.fontBold)
	moveCtrl(m.btnDiscover, pad, pad, s(170), s(28))

	lblIP := a.createCtrl("STATIC", "Manual LAN IP:", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(lblIP, pad+s(182), pad+s(5), s(94), s(20))
	m.edIP = a.createCtrl("EDIT", "", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idAddIP, hwnd, a.fontNormal)
	moveCtrl(m.edIP, pad+s(278), pad+s(2), s(136), s(24))

	lblP := a.createCtrl("STATIC", "Port:", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(lblP, pad+s(422), pad+s(5), s(34), s(20))
	m.edPort = a.createCtrl("EDIT", "631", wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idAddPort, hwnd, a.fontNormal)
	moveCtrl(m.edPort, pad+s(458), pad+s(2), s(56), s(24))

	m.cbTransport = a.createCtrl("COMBOBOX", "", wsChild|wsVisible|wsTabStop|wsVScroll|cbsDropDownList, 0, idAddTransport, hwnd, a.fontNormal)
	cbPopulate(m.cbTransport, []string{"auto", "ipps", "ipp", "raw9100"}, 0)
	moveCtrl(m.cbTransport, pad+s(522), pad+s(2), s(88), s(140))

	m.btnProbe = a.createCtrl("BUTTON", "Probe IP", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idAddProbeBtn, hwnd, a.fontBold)
	moveCtrl(m.btnProbe, pad+s(618), pad, s(96), s(28))

	m.lvCands = a.createCtrl("SysListView32", "", wsChild|wsVisible|wsBorder|wsTabStop|lvsReport|lvsSingleSel|lvsShowSelAlways, wsExClientEdge, idAddCandList, hwnd, a.fontNormal)
	_, _, _ = procSendMessageW.Call(m.lvCands, lvmSetExtStyle, 0, lvsExFullRowSel|lvsExDoubleBuf)
	lvAddColumns(m.lvCands, a.dpi, []colSpec{
		{"Printer Name", 180},
		{"Tier", 130},
		{"Endpoint", 160},
		{"UUID / SPKI", 130},
		{"Warning", 120},
	})
	moveCtrl(m.lvCands, pad, pad+s(38), s(720), s(270))

	m.lblDetail = a.createCtrl("STATIC", "Click 'Discover LAN Printers' or enter a local LAN IP. OpenPrinterDriver never auto-adds printers without your explicit confirmation.", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(m.lblDetail, pad, pad+s(316), s(720), s(64))

	m.chkCreateQ = a.createCtrl("BUTTON", "Also create safe side-by-side OS print queue", wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 0, idAddCreateQ, hwnd, a.fontNormal)
	moveCtrl(m.chkCreateQ, pad, pad+s(388), s(340), s(24))

	m.btnPair = a.createCtrl("BUTTON", "Pair Selected Printer", wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, idAddPairBtn, hwnd, a.fontBold)
	moveCtrl(m.btnPair, s(760)-pad-s(266), pad+s(416), s(160), s(30))
	m.btnClose = a.createCtrl("BUTTON", "Close", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idAddCloseBtn, hwnd, a.fontNormal)
	moveCtrl(m.btnClose, s(760)-pad-s(98), pad+s(416), s(86), s(30))

	_, _, _ = procSetFocus.Call(m.btnDiscover)
}

func (a *win32App) openQuirksModal(p webui.PrinterView) {
	if a.activeModal != nil {
		_, _, _ = procSetForegroundWindow.Call(a.activeModal.hwnd)
		return
	}
	s := func(v int) int { return scaleDPI(v, a.dpi) }
	cls16, _ := windows.UTF16PtrFromString(winClassModal)
	title16, _ := windows.UTF16PtrFromString("Firmware Quirks — " + security.StripControlAndBidi(p.DisplayName, 64))
	hwnd, _, _ := procCreateWindowExW.Call(
		wsExDlgModalFrame,
		uintptr(unsafe.Pointer(cls16)),
		uintptr(unsafe.Pointer(title16)),
		wsPopupWindow|wsCaption|wsSysMenu|wsVisible,
		180, 140, uintptr(s(500)), uintptr(s(380)),
		a.hwnd, 0, hInstanceCache, 0,
	)
	if hwnd == 0 {
		return
	}
	applyImmersiveDarkTitlebar(hwnd)
	_, _, _ = procEnableWindow.Call(a.hwnd, 0)

	m := &win32Modal{app: a, hwnd: hwnd, kind: "quirks", printerID: p.ID}
	a.activeModal = m
	wndMapMu.Lock()
	modalWndMap[hwnd] = m
	wndMapMu.Unlock()

	pad := s(16)
	y := pad
	mkChk := func(id uintptr, label string, checked bool) uintptr {
		h := a.createCtrl("BUTTON", label, wsChild|wsVisible|wsTabStop|bsAutoCheckBox, 0, id, hwnd, a.fontNormal)
		moveCtrl(h, pad, y, s(450), s(24))
		if checked {
			_, _, _ = procSendMessageW.Call(h, bmSetCheck, bstChecked, 0)
		}
		y += s(28)
		return h
	}
	m.chk100 = mkChk(idQDisable100, "Disable HTTP Expect: 100-continue (HP Smart Tank / DeskJet fix)", p.Quirks.DisableExpect100Continue)
	m.chkBufLen = mkChk(idQBufferedLen, "Force buffered Content-Length (disable chunked encoding)", p.Quirks.ForceBufferedContentLength)
	m.chkClose = mkChk(idQConnClose, "Force Connection: close after each IPP request", p.Quirks.ForceConnectionClose)
	m.chkIPP11 = mkChk(idQForceIPP11, "Force IPP/1.1 compatibility mode", p.Quirks.ForceIPP11)
	m.chkNoCJob = mkChk(idQDisableCJob, "Disable Create-Job / Send-Document (use Print-Job)", p.Quirks.DisableCreateJob)

	y += s(6)
	lblW := a.createCtrl("STATIC", "Wake Retry Delay (ms):", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(lblW, pad, y+s(3), s(160), s(22))
	m.edWakeDelay = a.createCtrl("EDIT", strconv.Itoa(p.Quirks.WakeRetryDelayMS), wsChild|wsVisible|wsBorder|wsTabStop|esAutoHScroll, wsExClientEdge, idQWakeDelay, hwnd, a.fontNormal)
	moveCtrl(m.edWakeDelay, pad+s(170), y, s(120), s(24))
	y += s(32)

	lblSB := a.createCtrl("STATIC", "Sheet-Back Override:", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(lblSB, pad, y+s(3), s(160), s(22))
	m.cbSheetBack = a.createCtrl("COMBOBOX", "", wsChild|wsVisible|wsTabStop|wsVScroll|cbsDropDownList, 0, idQSheetBack, hwnd, a.fontNormal)
	sbOpts := []string{"", "normal", "flipped", "rotated", "manual-tumble"}
	sbSel := 0
	for i, v := range sbOpts {
		if strings.EqualFold(v, p.Quirks.SheetBackOverride) {
			sbSel = i
		}
	}
	cbPopulate(m.cbSheetBack, []string{"(auto from printer)", "normal", "flipped", "rotated", "manual-tumble"}, sbSel)
	moveCtrl(m.cbSheetBack, pad+s(170), y, s(260), s(160))
	y += s(32)

	lblPF := a.createCtrl("STATIC", "Preferred PDL Format:", wsChild|wsVisible|ssLeft|ssNoPrefix, 0, 0, hwnd, a.fontNormal)
	moveCtrl(lblPF, pad, y+s(3), s(160), s(22))
	m.cbPrefPDL = a.createCtrl("COMBOBOX", "", wsChild|wsVisible|wsTabStop|wsVScroll|cbsDropDownList, 0, idQPreferredPDL, hwnd, a.fontNormal)
	pfOpts := []string{"", raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm, raster.FormatPDF, raster.FormatPCL5e}
	pfSel := 0
	for i, v := range pfOpts {
		if strings.EqualFold(v, p.Quirks.PreferredFormat) {
			pfSel = i
		}
	}
	cbPopulate(m.cbPrefPDL, []string{"(auto negotiate)", raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm, raster.FormatPDF, raster.FormatPCL5e}, pfSel)
	moveCtrl(m.cbPrefPDL, pad+s(170), y, s(260), s(180))
	y += s(44)

	m.btnQSave = a.createCtrl("BUTTON", "Save Quirks", wsChild|wsVisible|wsTabStop|bsDefPushButton, 0, idQSaveBtn, hwnd, a.fontBold)
	moveCtrl(m.btnQSave, s(500)-pad-s(210), y, s(106), s(30))
	m.btnQCancel = a.createCtrl("BUTTON", "Cancel", wsChild|wsVisible|wsTabStop|bsPushButton, 0, idQCancelBtn, hwnd, a.fontNormal)
	moveCtrl(m.btnQCancel, s(500)-pad-s(96), y, s(80), s(30))
}

func (m *win32Modal) closeModal() {
	_, _, _ = procEnableWindow.Call(m.app.hwnd, 1)
	_, _, _ = procDestroyWindow.Call(m.hwnd)
	_, _, _ = procSetForegroundWindow.Call(m.app.hwnd)
}

func (m *win32Modal) refreshCandidateList(cands []webui.DiscoveredPrinter) {
	m.candidates = cands
	_, _, _ = procSendMessageW.Call(m.lvCands, lvmDeleteAll, 0, 0)
	for i, c := range cands {
		ep := "(none)"
		if len(c.Endpoints) > 0 {
			ep = c.Endpoints[0].URI()
		}
		idInfo := c.Identity.UUID
		if c.SPKIFingerprint != "" {
			idInfo = c.SPKIFingerprint
		}
		lvInsertRow(m.lvCands, i, []string{c.DisplayName, c.TierLabel, ep, idInfo, c.TierWarning})
	}
	if len(cands) > 0 {
		lvSelectRow(m.lvCands, 0)
		m.updateCandidateDetail()
	}
}

func (m *win32Modal) updateCandidateDetail() {
	idx := lvSelectedIndex(m.lvCands)
	if idx < 0 || idx >= len(m.candidates) {
		return
	}
	c := m.candidates[idx]
	var b strings.Builder
	fmt.Fprintf(&b, "%s — %s", c.DisplayName, c.TierLabel)
	if c.SPKIFingerprint != "" {
		fmt.Fprintf(&b, "\nIPPS SPKI Fingerprint: %s", c.SPKIFingerprint)
	}
	if c.TierWarning != "" {
		fmt.Fprintf(&b, "\nWARNING: %s", c.TierWarning)
	}
	setWinText(m.lblDetail, b.String())
}

func (m *win32Modal) onCommand(ctrlID uintptr) {
	switch ctrlID {
	case idAddCloseBtn, idQCancelBtn:
		m.closeModal()

	case idAddDiscoverBtn:
		setWinText(m.lblDetail, "Scanning local LAN for IPP / mDNS / WSD / SNMP printers...")
		go func() {
			ctx, cancel := context.WithTimeout(m.app.ctx, 10*time.Second)
			defer cancel()
			res, err := m.app.ctrl.DiscoverPrinters(ctx)
			m.app.invoke(func() {
				if m.app.activeModal != m {
					return
				}
				if err != nil {
					setWinText(m.lblDetail, "Discovery failed: "+err.Error())
					return
				}
				m.refreshCandidateList(res.Candidates)
				if len(res.Candidates) == 0 {
					setWinText(m.lblDetail, "No LAN broadcast responses found. Enter the printer's local IP address above and click Probe IP.")
				}
			})
		}()

	case idAddProbeBtn:
		host := strings.TrimSpace(getWinText(m.edIP))
		var port uint16
		if p, err := strconv.Atoi(strings.TrimSpace(getWinText(m.edPort))); err == nil && p > 0 && p <= 65535 {
			port = uint16(p)
		}
		transports := []string{"", "ipps", "ipp", "raw9100"}
		tr := ""
		if idx := cbCurSel(m.cbTransport); idx >= 0 && idx < len(transports) {
			tr = transports[idx]
		}
		setWinText(m.lblDetail, "Probing "+host+"...")
		go func() {
			ctx, cancel := context.WithTimeout(m.app.ctx, 8*time.Second)
			defer cancel()
			cand, err := m.app.ctrl.ProbePrinter(ctx, host, port, tr)
			m.app.invoke(func() {
				if m.app.activeModal != m {
					return
				}
				if err != nil {
					setWinText(m.lblDetail, "Probe rejected/failed: "+err.Error())
					return
				}
				if cand != nil {
					list := append([]webui.DiscoveredPrinter{*cand}, m.candidates...)
					m.refreshCandidateList(list)
				}
			})
		}()

	case idAddPairBtn:
		idx := lvSelectedIndex(m.lvCands)
		if idx < 0 || idx >= len(m.candidates) {
			m.app.msgBox("Pair Printer", "Select a discovered or probed printer candidate first.", mbOK|mbIconInformation)
			return
		}
		cand := m.candidates[idx]
		createQ := isChecked(m.chkCreateQ)
		go func() {
			_, err := m.app.ctrl.PairCandidate(m.app.ctx, cand, createQ)
			m.app.invoke(func() {
				if err != nil {
					m.app.msgBox("Pair Failed", err.Error(), mbOK|mbIconError)
					return
				}
				if m.app.activeModal == m {
					m.closeModal()
				}
				m.app.triggerRefreshAsync()
			})
		}()

	case idQSaveBtn:
		b1 := isChecked(m.chk100)
		b2 := isChecked(m.chkBufLen)
		b3 := isChecked(m.chkClose)
		b4 := isChecked(m.chkIPP11)
		b5 := isChecked(m.chkNoCJob)
		delay, _ := strconv.Atoi(strings.TrimSpace(getWinText(m.edWakeDelay)))
		sbOpts := []string{"", "normal", "flipped", "rotated", "manual-tumble"}
		sb := ""
		if i := cbCurSel(m.cbSheetBack); i >= 0 && i < len(sbOpts) {
			sb = sbOpts[i]
		}
		pfOpts := []string{"", raster.FormatPWGRaster, raster.FormatURF, raster.FormatPCLm, raster.FormatPDF, raster.FormatPCL5e}
		pf := ""
		if i := cbCurSel(m.cbPrefPDL); i >= 0 && i < len(pfOpts) {
			pf = pfOpts[i]
		}
		req := webui.UpdateQuirksRequest{
			DisableExpect100Continue:   &b1,
			ForceBufferedContentLength: &b2,
			ForceConnectionClose:       &b3,
			ForceIPP11:                 &b4,
			DisableCreateJob:           &b5,
			WakeRetryDelayMS:           &delay,
			SheetBackOverride:          &sb,
			PreferredFormat:            &pf,
		}
		pid := m.printerID
		go func() {
			_, err := m.app.ctrl.UpdateQuirks(m.app.ctx, pid, req)
			m.app.invoke(func() {
				if err != nil {
					m.app.msgBox("Save Quirks Failed", err.Error(), mbOK|mbIconError)
					return
				}
				if m.app.activeModal == m {
					m.closeModal()
				}
				m.app.triggerRefreshAsync()
			})
		}()
	}
}

// --- System Tray Icon (Shell_NotifyIconW) ---

func (a *win32App) addTrayIcon() {
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = a.hwnd
	nid.UID = 1
	nid.UFlags = nifMessage | nifIcon | nifTip
	nid.UCallbackMessage = wmAppTray
	nid.HIcon = a.hIcon
	copyUTF16Fixed(nid.SzTip[:], "OpenPrinterDriver — Native Print Manager")
	r, _, _ := procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	a.trayAdded = r != 0
}

func (a *win32App) updateTrayTooltip(tip string) {
	if !a.trayAdded {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = a.hwnd
	nid.UID = 1
	nid.UFlags = nifTip
	copyUTF16Fixed(nid.SzTip[:], tip)
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *win32App) showTrayBalloon(title, message string, warning bool) {
	if !a.trayAdded {
		return
	}
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = a.hwnd
	nid.UID = 1
	nid.UFlags = nifInfo
	nid.DwInfoFlags = niifInfo
	if warning {
		nid.DwInfoFlags = niifWarning
	}
	copyUTF16Fixed(nid.SzInfoTitle[:], security.StripControlAndBidi(title, 60))
	copyUTF16Fixed(nid.SzInfo[:], security.StripControlAndBidi(message, 240))
	_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&nid)))
}

func (a *win32App) removeTrayIcon() {
	var nid notifyIconDataW
	nid.CbSize = uint32(unsafe.Sizeof(nid))
	nid.HWnd = a.hwnd
	nid.UID = 1
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	a.trayAdded = false
}

func (a *win32App) showWindowAndFocus() {
	_, _, _ = procShowWindow.Call(a.hwnd, swRestore)
	_, _, _ = procSetForegroundWindow.Call(a.hwnd)
}

func (a *win32App) showTrayMenu() {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendMenu := func(flags, id uintptr, text string) {
		var t16 *uint16
		if text != "" {
			t16, _ = windows.UTF16PtrFromString(text)
		}
		_, _, _ = procAppendMenuW.Call(hMenu, flags, id, uintptr(unsafe.Pointer(t16)))
	}
	appendMenu(mfString, idTrayOpen, "Open OpenPrinterDriver")
	appendMenu(mfString, idTrayDiscover, "Discover Printers...")
	appendMenu(mfString, idTrayTestPage, "Print Test Page")
	appendMenu(mfSeparator, 0, "")
	appendMenu(mfString, idTrayExit, "Exit")

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(a.hwnd)
	_, _, _ = procTrackPopupMenu.Call(hMenu, tpmRightBtn|tpmBottomAlgn, uintptr(pt.X), uintptr(pt.Y), 0, a.hwnd, 0)
}

func (a *win32App) msgBox(title, body string, flags uint32) int32 {
	t16, _ := windows.UTF16PtrFromString(security.StripControlAndBidi(title, 128))
	b16, _ := windows.UTF16PtrFromString(body)
	r, _, _ := procMessageBoxW.Call(a.hwnd, uintptr(unsafe.Pointer(b16)), uintptr(unsafe.Pointer(t16)), uintptr(flags))
	return int32(r)
}

// --- Window Procedures ---

func win32MainWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	wndMapMu.RLock()
	a := mainWndMap[hwnd]
	wndMapMu.RUnlock()
	if a == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}

	switch msg {
	case wmAppInvoke:
		a.drainInvokes()
		return 0
	case wmAppQuit:
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmAppTray:
		switch uint32(lParam & 0xFFFF) {
		case wmLButtonUp, wmLButtonDbl:
			a.showWindowAndFocus()
		case wmRButtonUp:
			a.showTrayMenu()
		}
		return 0
	case wmTimer:
		if wParam == timerRefreshID {
			a.triggerRefreshAsync()
		}
		return 0
	case wmSize:
		if wParam == sizeMinimized && a.trayAdded {
			_, _, _ = procShowWindow.Call(hwnd, swHide)
			return 0
		}
		a.layout()
		return 0
	case wmCommand:
		ctrlID := wParam & 0xFFFF
		notifyCode := (wParam >> 16) & 0xFFFF
		a.onCommand(ctrlID, notifyCode)
		return 0
	case wmNotify:
		// Dispatch using child control ID in wParam (zero uintptr->unsafe.Pointer casts!).
		switch wParam {
		case idTabControl:
			cur, _, _ := procSendMessageW.Call(a.tabCtrl, tcmGetCurSel, 0, 0)
			if int(cur) != a.activeTab && int(cur) >= 0 && int(cur) <= 3 {
				a.switchTab(int(cur))
			}
		case idPrintersList:
			_, _, _ = procInvalidateRect.Call(a.supplyStrip, 0, 1)
		}
		return 0
	case wmClose:
		a.cancel()
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0
	case wmDestroy:
		_, _, _ = procKillTimer.Call(hwnd, timerRefreshID)
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func win32PreviewWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmPaint {
		wndMapMu.RLock()
		a := prevWndMap[hwnd]
		wndMapMu.RUnlock()

		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		var rc winRect
		_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))

		bgBrush, _, _ := procCreateSolidBrush.Call(0x00EBE7E5) // RGB(229,231,235)
		_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), bgBrush)
		_, _, _ = procDeleteObject.Call(bgBrush)

		if a != nil {
			a.previewMu.RLock()
			bmp := a.previewBmp
			a.previewMu.RUnlock()
			if bmp.Width > 0 && bmp.Height > 0 && len(bmp.Pixels) > 0 {
				_, _, _ = procSetStretchBltMode.Call(hdc, halftoneStretch)
				dstW := int(rc.Right - rc.Left)
				dstH := int(rc.Bottom - rc.Top)
				_, _, _ = procStretchDIBits.Call(
					hdc,
					0, 0, uintptr(dstW), uintptr(dstH),
					0, 0, uintptr(bmp.Width), uintptr(bmp.Height),
					uintptr(unsafe.Pointer(&bmp.Pixels[0])),
					uintptr(unsafe.Pointer(&bmp.Info)),
					dibRGBColors,
					srccopyROP,
				)
			}
		}
		_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func win32SupplyWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if msg == wmPaint {
		wndMapMu.RLock()
		a := supplyWndMap[hwnd]
		wndMapMu.RUnlock()

		var ps paintStruct
		hdc, _, _ := procBeginPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		var rc winRect
		_, _, _ = procGetClientRect.Call(hwnd, uintptr(unsafe.Pointer(&rc)))

		bgBrush, _, _ := procCreateSolidBrush.Call(0x00FAF8F7)
		_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&rc)), bgBrush)
		_, _, _ = procDeleteObject.Call(bgBrush)
		_, _, _ = procSetBkMode.Call(hdc, transparentBk)

		if a != nil {
			paintSupplyStrip(hdc, rc, a)
		}
		_, _, _ = procEndPaint.Call(hwnd, uintptr(unsafe.Pointer(&ps)))
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func paintSupplyStrip(hdc uintptr, rc winRect, a *win32App) {
	s := func(v int) int32 { return int32(scaleDPI(v, a.dpi)) }
	p, ok := a.selectedPrinter()
	oldFont, _, _ := procSelectObject.Call(hdc, a.fontBold)
	defer procSelectObject.Call(hdc, oldFont)

	if !ok {
		_, _, _ = procSetTextColor.Call(hdc, 0x006B7280)
		tr := winRect{rc.Left + s(12), rc.Top + s(8), rc.Right - s(12), rc.Bottom - s(8)}
		drawTextString(hdc, "Select a printer above to inspect live ink/toner gauges and IP auto-heal details.", &tr, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		return
	}

	_, _, _ = procSetTextColor.Call(hdc, 0x001F2937)
	hdr := fmt.Sprintf("%s  —  %s", p.DisplayName, FormatPrinterState(p.Health.State))
	if heal := FormatAutoHealNotice(p); heal != "" {
		hdr += "   |   " + heal
	}
	topR := winRect{rc.Left + s(10), rc.Top + s(4), rc.Right - s(10), rc.Top + s(24)}
	drawTextString(hdc, hdr, &topR, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)

	_, _, _ = procSelectObject.Call(hdc, a.fontNormal)
	if len(p.Health.Supplies) == 0 {
		_, _, _ = procSetTextColor.Call(hdc, 0x006B7280)
		botR := winRect{rc.Left + s(10), rc.Top + s(28), rc.Right - s(10), rc.Bottom - s(6)}
		drawTextString(hdc, "Supplies: Printer did not report live ink/toner levels.", &botR, dtLeft|dtVCenter|dtSingleLine|dtEndEllipsis)
		return
	}

	x := rc.Left + s(10)
	barW := s(130)
	barH := s(12)
	maxItems := minInt(len(p.Health.Supplies), 6)
	for i := 0; i < maxItems; i++ {
		sup := p.Health.Supplies[i]
		if x+barW > rc.Right-s(10) {
			break
		}
		lbl := sup.Name
		pct := sup.Level
		valStr := fmt.Sprintf("%d%%", pct)
		if pct == -3 {
			valStr = "OK"
			pct = 65
		} else if pct == -2 {
			valStr = "?"
			pct = 0
		} else if pct < 0 {
			valStr = "N/A"
			pct = 0
		}
		lblR := winRect{x, rc.Top + s(24), x + barW, rc.Top + s(40)}
		_, _, _ = procSetTextColor.Call(hdc, 0x00374151)
		drawTextString(hdc, fmt.Sprintf("%s (%s)", security.StripControlAndBidi(lbl, 16), valStr), &lblR, dtLeft|dtSingleLine|dtEndEllipsis)

		// Track background
		trackR := winRect{x, rc.Top + s(43), x + barW, rc.Top + s(43) + barH}
		trackBr, _, _ := procCreateSolidBrush.Call(0x00E5E7EB)
		_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&trackR)), trackBr)
		_, _, _ = procDeleteObject.Call(trackBr)

		if pct > 0 {
			if pct > 100 {
				pct = 100
			}
			fillW := int32(int(barW) * pct / 100)
			if fillW < 2 {
				fillW = 2
			}
			fillR := winRect{trackR.Left, trackR.Top, trackR.Left + fillW, trackR.Bottom}
			col := parseColorRef(sup.ColorHex)
			fillBr, _, _ := procCreateSolidBrush.Call(col)
			_, _, _ = procFillRect.Call(hdc, uintptr(unsafe.Pointer(&fillR)), fillBr)
			_, _, _ = procDeleteObject.Call(fillBr)
		}
		x += barW + s(16)
	}
}

func win32ModalWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	wndMapMu.RLock()
	m := modalWndMap[hwnd]
	wndMapMu.RUnlock()
	if m == nil {
		r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
		return r
	}
	switch msg {
	case wmCommand:
		m.onCommand(wParam & 0xFFFF)
		return 0
	case wmNotify:
		if wParam == idAddCandList {
			m.updateCandidateDetail()
		}
		return 0
	case wmClose:
		m.closeModal()
		return 0
	case wmNCDestroy:
		wndMapMu.Lock()
		delete(modalWndMap, hwnd)
		wndMapMu.Unlock()
		if m.app.activeModal == m {
			m.app.activeModal = nil
		}
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

// --- Low-level Win32 Control Helpers ---

type colSpec struct {
	title string
	width int
}

func lvAddColumns(lv uintptr, dpi int, cols []colSpec) {
	for i, c := range cols {
		t16, _ := windows.UTF16PtrFromString(c.title)
		col := lvColumnW{
			Mask:     lvcfFmt | lvcfWidth | lvcfText | lvcfSubItem,
			Cx:       int32(scaleDPI(c.width, dpi)),
			PszText:  t16,
			ISubItem: int32(i),
		}
		_, _, _ = procSendMessageW.Call(lv, lvmInsertColW, uintptr(i), uintptr(unsafe.Pointer(&col)))
	}
}

func lvInsertRow(lv uintptr, rowIdx int, cells []string) {
	if len(cells) == 0 {
		return
	}
	t0, _ := windows.UTF16PtrFromString(security.StripControlAndBidi(cells[0], 160))
	item := lvItemW{
		Mask:    lvifText,
		IItem:   int32(rowIdx),
		PszText: t0,
	}
	idx, _, _ := procSendMessageW.Call(lv, lvmInsertItemW, 0, uintptr(unsafe.Pointer(&item)))
	for c := 1; c < len(cells); c++ {
		tc, _ := windows.UTF16PtrFromString(security.StripControlAndBidi(cells[c], 200))
		sub := lvItemW{
			Mask:     lvifText,
			IItem:    int32(idx),
			ISubItem: int32(c),
			PszText:  tc,
		}
		_, _, _ = procSendMessageW.Call(lv, lvmSetItemW, 0, uintptr(unsafe.Pointer(&sub)))
	}
}

func lvSelectedIndex(lv uintptr) int {
	r, _, _ := procSendMessageW.Call(lv, lvmGetNextItem, ^uintptr(0), lvniSelected)
	return int(int32(r))
}

func lvSelectRow(lv uintptr, row int) {
	const lvisSelected = 0x0002
	const lvisFocused = 0x0001
	const lvifState = 0x0008
	item := lvItemW{
		Mask:      lvifState,
		IItem:     int32(row),
		State:     lvisSelected | lvisFocused,
		StateMask: lvisSelected | lvisFocused,
	}
	_, _, _ = procSendMessageW.Call(lv, lvmSetItemW, 0, uintptr(unsafe.Pointer(&item)))
}

func cbPopulate(cb uintptr, items []string, selectIdx int) {
	_, _, _ = procSendMessageW.Call(cb, cbResetContent, 0, 0)
	for _, s := range items {
		t16, _ := windows.UTF16PtrFromString(s)
		_, _, _ = procSendMessageW.Call(cb, cbAddString, 0, uintptr(unsafe.Pointer(t16)))
	}
	if len(items) > 0 {
		if selectIdx < 0 || selectIdx >= len(items) {
			selectIdx = 0
		}
		_, _, _ = procSendMessageW.Call(cb, cbSetCurSel, uintptr(selectIdx), 0)
	}
}

func cbCurSel(cb uintptr) int {
	r, _, _ := procSendMessageW.Call(cb, cbGetCurSel, 0, 0)
	return int(int32(r))
}

func isChecked(chk uintptr) bool {
	r, _, _ := procSendMessageW.Call(chk, bmGetCheck, 0, 0)
	return r == bstChecked
}

func moveCtrl(h uintptr, x, y, w, height int) {
	if h == 0 {
		return
	}
	_, _, _ = procMoveWindow.Call(h, uintptr(x), uintptr(y), uintptr(maxInt(0, w)), uintptr(maxInt(0, height)), 1)
}

func setWinText(h uintptr, s string) {
	if h == 0 {
		return
	}
	t16, _ := windows.UTF16PtrFromString(s)
	_, _, _ = procSetWindowTextW.Call(h, uintptr(unsafe.Pointer(t16)))
}

func getWinText(h uintptr) string {
	if h == 0 {
		return ""
	}
	n, _, _ := procGetWindowTextLengthW.Call(h)
	if n == 0 {
		return ""
	}
	buf := make([]uint16, n+1)
	_, _, _ = procGetWindowTextW.Call(h, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	return windows.UTF16ToString(buf)
}

func copyUTF16Fixed(dst []uint16, s string) {
	if len(dst) == 0 {
		return
	}
	u, _ := windows.UTF16FromString(s)
	if len(u) > len(dst) {
		u = u[:len(dst)]
		u[len(u)-1] = 0
	}
	copy(dst, u)
}

func drawTextString(hdc uintptr, s string, rc *winRect, flags uint32) {
	u, _ := windows.UTF16FromString(s)
	if len(u) == 0 {
		return
	}
	_, _, _ = procDrawTextW.Call(hdc, uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(rc)), uintptr(flags))
}

// parseColorRef converts "#RRGGBB" to Win32 COLORREF (0x00BBGGRR).
func parseColorRef(hexStr string) uintptr {
	s := strings.TrimPrefix(strings.TrimSpace(hexStr), "#")
	if len(s) != 6 {
		return 0x00D84E1D // Accent blue RGB(29,78,216) -> BGR
	}
	v, err := strconv.ParseUint(s, 16, 32)
	if err != nil {
		return 0x00D84E1D
	}
	r := (v >> 16) & 0xFF
	g := (v >> 8) & 0xFF
	b := v & 0xFF
	return uintptr((b << 16) | (g << 8) | r)
}
