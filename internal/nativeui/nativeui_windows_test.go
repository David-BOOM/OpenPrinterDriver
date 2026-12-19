//go:build windows

package nativeui

import (
	"context"
	"image"
	"image/color"
	"testing"
	"time"
)

func TestWin32ClassRegistrationDPIFontAndPreviewDIB(t *testing.T) {
	if err := ensureWin32Classes(); err != nil {
		t.Fatalf("ensureWin32Classes: %v", err)
	}
	// Idempotent second call
	if err := ensureWin32Classes(); err != nil {
		t.Fatalf("second ensureWin32Classes: %v", err)
	}

	// DPI helper scaling verification
	if got := scaleDPI(100, 96); got != 100 {
		t.Errorf("scaleDPI(100, 96) = %d, want 100", got)
	}
	if got := scaleDPI(100, 144); got != 150 {
		t.Errorf("scaleDPI(100, 144) = %d, want 150", got)
	}
	if got := scaleDPI(100, 192); got != 200 {
		t.Errorf("scaleDPI(100, 192) = %d, want 200", got)
	}

	// ClearType Segoe UI font creation + clean GDI DeleteObject
	hFont := createSegoeUIFont(120, 9, fwNormal)
	if hFont == 0 {
		t.Fatalf("createSegoeUIFont returned NULL HFONT")
	}
	_, _, _ = procDeleteObject.Call(hFont)

	// PreviewBitmap top-down BGRA DIB conversion verification
	src := image.NewNRGBA(image.Rect(0, 0, 2, 2))
	src.SetNRGBA(0, 0, color.NRGBA{R: 0xAA, G: 0xBB, B: 0xCC, A: 0xFF})
	src.SetNRGBA(1, 0, color.NRGBA{R: 0x00, G: 0x00, B: 0x00, A: 0x00}) // transparent -> white over white
	bmp := NRGBAtoPreviewBitmap(src)
	if bmp.Width != 2 || bmp.Height != 2 || bmp.Info.Header.BiHeight != -2 || bmp.Info.Header.BiBitCount != 32 {
		t.Fatalf("unexpected DIB header: %+v", bmp.Info.Header)
	}
	// Pixel (0,0) in BGRA order: B=0xCC, G=0xBB, R=0xAA, A=0xFF
	if bmp.Pixels[0] != 0xCC || bmp.Pixels[1] != 0xBB || bmp.Pixels[2] != 0xAA || bmp.Pixels[3] != 0xFF {
		t.Fatalf("pixel (0,0) BGRA mismatch: got [%02X %02X %02X %02X]", bmp.Pixels[0], bmp.Pixels[1], bmp.Pixels[2], bmp.Pixels[3])
	}
	// Pixel (1,0) transparent composited over white: 0xFF, 0xFF, 0xFF, 0xFF
	if bmp.Pixels[4] != 0xFF || bmp.Pixels[5] != 0xFF || bmp.Pixels[6] != 0xFF || bmp.Pixels[7] != 0xFF {
		t.Fatalf("pixel (1,0) alpha-over-white mismatch: got [%02X %02X %02X %02X]", bmp.Pixels[4], bmp.Pixels[5], bmp.Pixels[6], bmp.Pixels[7])
	}
}

func TestWin32MainWindowLifecycleAndCancelTeardown(t *testing.T) {
	app, err := New(Config{
		Backend:        newMockBackend(),
		AppVersion:     "test-win32",
		IPPPort:        16310,
		StartMinimized: true,
		DisableTray:    true,
	})
	if err != nil {
		t.Fatalf("nativeui.New: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 350*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- app.Run(ctx)
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Win32 App.Run returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("Win32 App.Run did not exit cleanly after ctx cancel")
	}
}
