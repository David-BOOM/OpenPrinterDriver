package raster

import (
	"bufio"
	"bytes"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"io"
	"math"
	"strings"
)

const (
	maxEncodedImageBytes = 256 << 20 // 256 MiB encoded PNG/JPEG cap
	maxPlainTextBytes    = 4 << 20   // 4 MiB plain-text cap
)

// DecodeInput decodes an incoming print stream into PageCanvases.
// Supported formats: image/pwg-raster, image/urf, image/png, image/jpeg,
// text/plain, and application/pdf (via RenderPDFHook). Empty or octet-stream
// formats are sniffed from leading magic bytes.
func DecodeInput(r io.Reader, format string, opts JobOptions) ([]PageCanvas, error) {
	br := bufio.NewReaderSize(r, 32*1024)
	mime := normalizeMIME(format)
	if mime == "" || mime == "application/octet-stream" {
		mime = sniffFormat(br)
	}

	dpi := effectiveDPI(0, opts.TargetDPI)
	if dpi > MaxDPI {
		return nil, fmt.Errorf("%w: %d", ErrInvalidDPI, dpi)
	}

	switch mime {
	case FormatPWGRaster:
		return DecodePWG(br)
	case FormatURF:
		return DecodeURF(br)
	case FormatPNG:
		return decodePNG(br, dpi, opts.MediaName)
	case FormatJPEG:
		return decodeJPEG(br, dpi, opts.MediaName)
	case FormatTextPlain:
		return RenderPlainText(br, opts)
	case FormatPDF:
		if RenderPDFHook == nil {
			return nil, ErrPDFRasterizerUnavailable
		}
		return RenderPDFHook(br, opts)
	default:
		return nil, fmt.Errorf("%w: %q", ErrInvalidFormat, format)
	}
}

func normalizeMIME(s string) string {
	if idx := strings.IndexByte(s, ';'); idx >= 0 {
		s = s[:idx]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "image/pwg-raster":
		return FormatPWGRaster
	case "image/urf":
		return FormatURF
	case "application/pclm":
		return FormatPCLm
	case "application/vnd.hp-pcl":
		return FormatPCL5e
	case "image/png":
		return FormatPNG
	case "image/jpeg", "image/jpg":
		return FormatJPEG
	case "text/plain":
		return FormatTextPlain
	case "application/pdf":
		return FormatPDF
	default:
		return s
	}
}

func sniffFormat(br *bufio.Reader) string {
	head, _ := br.Peek(16)
	switch {
	case len(head) >= 4 && string(head[:4]) == PWGSyncWord:
		return FormatPWGRaster
	case len(head) >= 8 && string(head[:8]) == URFMagic:
		return FormatURF
	case len(head) >= 8 && bytes.Equal(head[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}):
		return FormatPNG
	case len(head) >= 3 && head[0] == 0xFF && head[1] == 0xD8 && head[2] == 0xFF:
		return FormatJPEG
	case len(head) >= 5 && string(head[:5]) == "%PDF-":
		return FormatPDF
	default:
		return FormatTextPlain
	}
}

func decodePNG(r io.Reader, dpi int, mediaName string) ([]PageCanvas, error) {
	lr := io.LimitReader(r, maxEncodedImageBytes)
	var prefix bytes.Buffer
	cfg, err := png.DecodeConfig(io.TeeReader(lr, &prefix))
	if err != nil {
		return nil, fmt.Errorf("%w: png header: %v", ErrCorruptStream, err)
	}
	if err := ValidateDimensions(cfg.Width, cfg.Height, dpi); err != nil {
		return nil, err
	}
	img, err := png.Decode(io.MultiReader(&prefix, lr))
	if err != nil {
		return nil, fmt.Errorf("%w: png decode: %v", ErrCorruptStream, err)
	}
	return []PageCanvas{{
		Image:     imageToNRGBA(img),
		DPI:       dpi,
		MediaName: mediaName,
	}}, nil
}

func decodeJPEG(r io.Reader, dpi int, mediaName string) ([]PageCanvas, error) {
	lr := io.LimitReader(r, maxEncodedImageBytes)
	var prefix bytes.Buffer
	cfg, err := jpeg.DecodeConfig(io.TeeReader(lr, &prefix))
	if err != nil {
		return nil, fmt.Errorf("%w: jpeg header: %v", ErrCorruptStream, err)
	}
	if err := ValidateDimensions(cfg.Width, cfg.Height, dpi); err != nil {
		return nil, err
	}
	img, err := jpeg.Decode(io.MultiReader(&prefix, lr))
	if err != nil {
		return nil, fmt.Errorf("%w: jpeg decode: %v", ErrCorruptStream, err)
	}
	return []PageCanvas{{
		Image:     imageToNRGBA(img),
		DPI:       dpi,
		MediaName: mediaName,
	}}, nil
}

func imageToNRGBA(src image.Image) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	if nrgba, ok := src.(*image.NRGBA); ok && b.Min.X == 0 && b.Min.Y == 0 {
		return nrgba
	}
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	draw.Draw(dst, dst.Bounds(), src, b.Min, draw.Src)
	return dst
}

// RenderPlainText lays out UTF-8 plain text onto paginated PageCanvases using
// the embedded 8x16 bitmap font with zero OS font dependencies.
func RenderPlainText(r io.Reader, opts JobOptions) ([]PageCanvas, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxPlainTextBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPlainTextBytes {
		return nil, fmt.Errorf("%w: plain text exceeds %d bytes", ErrTotalBytesExceeded, maxPlainTextBytes)
	}

	dpi := effectiveDPI(0, opts.TargetDPI)
	if dpi > MaxDPI {
		return nil, fmt.Errorf("%w: %d", ErrInvalidDPI, dpi)
	}
	spec := LookupMedia(opts.MediaName)
	pageW, pageH := spec.PixelsAtDPI(dpi)
	if err := ValidateDimensions(pageW, pageH, dpi); err != nil {
		return nil, err
	}

	scale := int(math.Round(float64(dpi) / 100.0))
	if scale < 1 {
		scale = 1
	}
	charW := fontGlyphW * scale
	lineH := (fontGlyphH + 2) * scale

	margin := int(math.Round(0.5 * float64(dpi)))
	minDim := minInt(pageW, pageH)
	if margin > minDim/10 {
		margin = minDim / 10
	}

	cols := (pageW - 2*margin) / charW
	if cols < 1 {
		cols = 1
	}
	rowsPerPage := (pageH - 2*margin) / lineH
	if rowsPerPage < 1 {
		rowsPerPage = 1
	}

	// Normalize line endings and paginate lines (respecting form-feed \f).
	normalized := strings.ReplaceAll(string(data), "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")

	var pageLines [][]string
	curPage := make([]string, 0, rowsPerPage)
	flushPage := func() {
		pageLines = append(pageLines, curPage)
		curPage = make([]string, 0, rowsPerPage)
	}

	for _, rawLine := range strings.Split(normalized, "\n") {
		if strings.ContainsRune(rawLine, '\f') {
			parts := strings.Split(rawLine, "\f")
			for pi, part := range parts {
				for _, wrapped := range wrapTextLine(expandTabs(part, 4), cols) {
					if len(curPage) >= rowsPerPage {
						flushPage()
					}
					curPage = append(curPage, wrapped)
				}
				if pi < len(parts)-1 {
					flushPage()
				}
			}
			continue
		}
		for _, wrapped := range wrapTextLine(expandTabs(rawLine, 4), cols) {
			if len(curPage) >= rowsPerPage {
				flushPage()
			}
			curPage = append(curPage, wrapped)
		}
	}
	if len(curPage) > 0 || len(pageLines) == 0 {
		pageLines = append(pageLines, curPage)
	}

	if len(pageLines) > MaxPagesPerJob {
		return nil, fmt.Errorf("%w: text renders to %d pages", ErrTooManyPages, len(pageLines))
	}

	textColor := color.NRGBA{R: 0x10, G: 0x10, B: 0x10, A: 0xFF}
	pages := make([]PageCanvas, 0, len(pageLines))
	for _, lines := range pageLines {
		img := newWhiteNRGBA(pageW, pageH)
		for rowIdx, line := range lines {
			drawText(img, margin, margin+rowIdx*lineH, scale, line, textColor)
		}
		pages = append(pages, PageCanvas{
			Image:     img,
			DPI:       dpi,
			MediaName: spec.Name,
		})
	}
	return pages, nil
}

func expandTabs(s string, tabWidth int) string {
	if !strings.ContainsRune(s, '\t') {
		return s
	}
	var b strings.Builder
	col := 0
	for _, r := range s {
		if r == '\t' {
			spaces := tabWidth - (col % tabWidth)
			for i := 0; i < spaces; i++ {
				b.WriteByte(' ')
			}
			col += spaces
		} else {
			b.WriteRune(r)
			col++
		}
	}
	return b.String()
}

func wrapTextLine(line string, maxCols int) []string {
	runes := []rune(line)
	if len(runes) <= maxCols {
		return []string{line}
	}
	var out []string
	for len(runes) > maxCols {
		split := maxCols
		// Prefer breaking at last space within the line if available.
		for i := maxCols; i > maxCols/2; i-- {
			if runes[i-1] == ' ' {
				split = i
				break
			}
		}
		out = append(out, strings.TrimRight(string(runes[:split]), " "))
		runes = runes[split:]
		for len(runes) > 0 && runes[0] == ' ' {
			runes = runes[1:]
		}
	}
	if len(runes) > 0 {
		out = append(out, string(runes))
	}
	return out
}

// GenerateTestPage creates a self-contained diagnostic test page featuring
// alignment margins, registration crosshairs, color swatches, a 16-step grayscale
// ramp, resolution hairlines, checkerboard pattern, and printer identification
// rendered with the embedded 8x16 bitmap font.
func GenerateTestPage(printerName, id string, dpi int, media string, colorMode ColorMode) PageCanvas {
	if dpi <= 0 {
		dpi = 300
	} else if dpi > MaxDPI {
		dpi = MaxDPI
	}
	spec := LookupMedia(media)
	w, h := spec.PixelsAtDPI(dpi)
	img := newWhiteNRGBA(w, h)

	if printerName == "" {
		printerName = "OpenPrinterDriver Printer"
	}
	if id == "" {
		id = "unknown"
	}
	if colorMode == "" {
		colorMode = ColorModeColor
	}

	scale := int(math.Round(float64(dpi) / 100.0))
	if scale < 1 {
		scale = 1
	}
	margin := int(math.Round(0.25 * float64(dpi)))
	if maxM := minInt(w, h) / 12; margin > maxM {
		margin = maxM
	}
	if margin < 4 {
		margin = 4
	}
	borderThick := maxInt(1, scale/2)

	black := color.NRGBA{0x11, 0x11, 0x11, 0xFF}
	midGray := color.NRGBA{0x66, 0x66, 0x66, 0xFF}
	accent := color.NRGBA{0x1D, 0x4E, 0xD8, 0xFF}

	// 1. Outer alignment margin frame + corner registration crosshairs.
	frame := image.Rect(margin, margin, w-margin, h-margin)
	strokeRect(img, frame, borderThick, midGray)

	crossLen := maxInt(6, margin/2)
	drawCrosshair(img, margin, margin, crossLen, black)
	drawCrosshair(img, w-margin-1, margin, crossLen, black)
	drawCrosshair(img, margin, h-margin-1, crossLen, black)
	drawCrosshair(img, w-margin-1, h-margin-1, crossLen, black)

	// Inner content origin.
	pad := maxInt(8, margin)
	x0 := frame.Min.X + pad
	y := frame.Min.Y + pad
	contentW := frame.Dx() - 2*pad

	// 2. Title banner and printer metadata.
	titleScale := maxInt(1, scale+scale/2)
	bannerH := fontGlyphH*titleScale + pad
	fillRect(img, image.Rect(x0, y, x0+contentW, y+bannerH), accent)
	drawText(img, x0+pad/2, y+pad/2, titleScale, "OpenPrinterDriver Test Page", color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF})
	y += bannerH + pad

	lineH := (fontGlyphH + 4) * scale
	drawText(img, x0, y, scale, fmt.Sprintf("Printer: %s", printerName), black)
	y += lineH
	drawText(img, x0, y, scale, fmt.Sprintf("ID:      %s", id), black)
	y += lineH
	drawText(img, x0, y, scale, fmt.Sprintf("Media:   %s (%s)  DPI: %d  Mode: %s", spec.Name, spec.PWGName, dpi, colorMode), black)
	y += lineH + pad/2

	// 3. Color swatches (R, G, B, C, M, Y, K, W).
	drawText(img, x0, y, scale, "Color Calibration Swatches:", black)
	y += lineH
	swatches := []struct {
		label string
		col   color.NRGBA
	}{
		{"R", color.NRGBA{0xE6, 0x19, 0x4B, 0xFF}},
		{"G", color.NRGBA{0x3C, 0xB4, 0x4B, 0xFF}},
		{"B", color.NRGBA{0x43, 0x63, 0xD8, 0xFF}},
		{"C", color.NRGBA{0x00, 0xFF, 0xFF, 0xFF}},
		{"M", color.NRGBA{0xFF, 0x00, 0xFF, 0xFF}},
		{"Y", color.NRGBA{0xFF, 0xFF, 0x00, 0xFF}},
		{"K", color.NRGBA{0x00, 0x00, 0x00, 0xFF}},
		{"W", color.NRGBA{0xFF, 0xFF, 0xFF, 0xFF}},
	}
	swatchW := contentW / len(swatches)
	swatchH := maxInt(24, h/14)
	for i, sw := range swatches {
		r := image.Rect(x0+i*swatchW, y, x0+(i+1)*swatchW-maxInt(2, scale), y+swatchH)
		fillRect(img, r, sw.col)
		strokeRect(img, r, borderThick, black)
		drawText(img, r.Min.X+4, r.Max.Y+4, scale, sw.label, black)
	}
	y += swatchH + lineH + pad/2

	// 4. 16-step Grayscale Ramp (0..255).
	drawText(img, x0, y, scale, "Grayscale Ramp (0% - 100%):", black)
	y += lineH
	const rampSteps = 16
	stepW := contentW / rampSteps
	rampH := maxInt(20, h/18)
	for i := 0; i < rampSteps; i++ {
		v := uint8(i * 255 / (rampSteps - 1))
		r := image.Rect(x0+i*stepW, y, x0+(i+1)*stepW, y+rampH)
		fillRect(img, r, color.NRGBA{v, v, v, 0xFF})
	}
	strokeRect(img, image.Rect(x0, y, x0+stepW*rampSteps, y+rampH), borderThick, black)
	y += rampH + pad

	// 5. Resolution hairlines & checkerboard pattern.
	drawText(img, x0, y, scale, "Resolution Hairlines (1px / 2px / 4px) & Checkerboard:", black)
	y += lineH
	patH := maxInt(32, h/10)
	blockW := contentW / 3
	if blockW > 8 && y+patH < frame.Max.Y-lineH*3 {
		// Left block: horizontal hairlines (1px, 2px, 4px pitch).
		hRect := image.Rect(x0, y, x0+blockW-pad/2, y+patH)
		strokeRect(img, hRect, borderThick, midGray)
		band := hRect.Dy() / 3
		for py := hRect.Min.Y + 2; py < hRect.Max.Y-2; py++ {
			rel := py - hRect.Min.Y
			pitch := 2
			if rel >= 2*band {
				pitch = 8
			} else if rel >= band {
				pitch = 4
			}
			if (rel % pitch) < pitch/2 {
				fillRect(img, image.Rect(hRect.Min.X+2, py, hRect.Max.X-2, py+1), black)
			}
		}

		// Middle block: vertical hairlines (1px, 2px, 4px pitch).
		vRect := image.Rect(x0+blockW, y, x0+2*blockW-pad/2, y+patH)
		strokeRect(img, vRect, borderThick, midGray)
		vBand := vRect.Dx() / 3
		for px := vRect.Min.X + 2; px < vRect.Max.X-2; px++ {
			rel := px - vRect.Min.X
			pitch := 2
			if rel >= 2*vBand {
				pitch = 8
			} else if rel >= vBand {
				pitch = 4
			}
			if (rel % pitch) < pitch/2 {
				fillRect(img, image.Rect(px, vRect.Min.Y+2, px+1, vRect.Max.Y-2), black)
			}
		}

		// Right block: crisp checkerboard patch.
		cRect := image.Rect(x0+2*blockW, y, x0+contentW, y+patH)
		strokeRect(img, cRect, borderThick, midGray)
		sq := maxInt(2, scale*2)
		for py := cRect.Min.Y + 2; py < cRect.Max.Y-2; py++ {
			for px := cRect.Min.X + 2; px < cRect.Max.X-2; px++ {
				if (((px - cRect.Min.X) / sq) + ((py - cRect.Min.Y) / sq))%2 == 0 {
					img.SetNRGBA(px, py, black)
				}
			}
		}
		y += patH + pad
	}

	// 6. Typography sample.
	if y+lineH*2 < frame.Max.Y {
		drawText(img, x0, y, scale, "The quick brown fox jumps over the lazy dog 0123456789", black)
		y += lineH
		drawText(img, x0, y, scale, "ABCDEFGHIJKLMNOPQRSTUVWXYZ abcdefghijklmnopqrstuvwxyz", midGray)
	}

	switch colorMode {
	case ColorModeGrayscale:
		img = ToGrayscaleNRGBA(img)
	case ColorModeBiLevel:
		img = BiLevelToNRGBA(ToBiLevel(img, DitherFloydSteinberg))
	}

	return PageCanvas{
		Image:     img,
		DPI:       dpi,
		MediaName: spec.Name,
	}
}

func fillRect(img *image.NRGBA, r image.Rectangle, c color.NRGBA) {
	r = r.Intersect(img.Bounds())
	for y := r.Min.Y; y < r.Max.Y; y++ {
		row := img.Pix[y*img.Stride:]
		for x := r.Min.X; x < r.Max.X; x++ {
			i := x * 4
			row[i] = c.R
			row[i+1] = c.G
			row[i+2] = c.B
			row[i+3] = c.A
		}
	}
}

func drawCrosshair(img *image.NRGBA, cx, cy, halfLen int, c color.NRGBA) {
	b := img.Bounds()
	for dx := -halfLen; dx <= halfLen; dx++ {
		x := cx + dx
		if x >= b.Min.X && x < b.Max.X && cy >= b.Min.Y && cy < b.Max.Y {
			img.SetNRGBA(x, cy, c)
		}
	}
	for dy := -halfLen; dy <= halfLen; dy++ {
		y := cy + dy
		if cx >= b.Min.X && cx < b.Max.X && y >= b.Min.Y && y < b.Max.Y {
			img.SetNRGBA(cx, y, c)
		}
	}
}
