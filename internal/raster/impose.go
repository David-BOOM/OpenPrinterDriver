package raster

import (
	"context"
	"fmt"
	"image"
	"image/color"
	"math"
	"strconv"
	"strings"
	"time"
)

// ParsePageRanges parses a 1-based page range specification such as "1-3,5,7-9"
// against totalPages and returns the deduplicated 1-based page numbers to print.
// Empty spec returns all pages [1..totalPages].
func ParsePageRanges(spec string, totalPages int) ([]int, error) {
	if totalPages <= 0 {
		return nil, fmt.Errorf("%w: totalPages must be positive", ErrInvalidPageRange)
	}
	spec = strings.TrimSpace(spec)
	if spec == "" {
		if totalPages > MaxPagesPerJob {
			return nil, fmt.Errorf("%w: %d pages", ErrTooManyPages, totalPages)
		}
		all := make([]int, totalPages)
		for i := range all {
			all[i] = i + 1
		}
		return all, nil
	}

	parts := strings.Split(spec, ",")
	seen := make(map[int]bool, totalPages)
	out := make([]int, 0, totalPages)

	addPage := func(p int) error {
		if seen[p] {
			return nil
		}
		if len(out) >= MaxPagesPerJob {
			return fmt.Errorf("%w: range exceeds %d pages", ErrTooManyPages, MaxPagesPerJob)
		}
		seen[p] = true
		out = append(out, p)
		return nil
	}

	for _, raw := range parts {
		tok := strings.TrimSpace(raw)
		if tok == "" {
			return nil, fmt.Errorf("%w: empty range segment in %q", ErrInvalidPageRange, spec)
		}
		if strings.Contains(tok, "-") {
			bounds := strings.Split(tok, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("%w: invalid range %q", ErrInvalidPageRange, tok)
			}
			sStr := strings.TrimSpace(bounds[0])
			eStr := strings.TrimSpace(bounds[1])
			if sStr == "" && eStr == "" {
				return nil, fmt.Errorf("%w: empty bounds %q", ErrInvalidPageRange, tok)
			}

			start := 1
			if sStr != "" {
				v, err := strconv.Atoi(sStr)
				if err != nil || v < 1 {
					return nil, fmt.Errorf("%w: invalid start page %q", ErrInvalidPageRange, sStr)
				}
				start = v
			}

			end := totalPages
			if eStr != "" {
				v, err := strconv.Atoi(eStr)
				if err != nil || v < 1 {
					return nil, fmt.Errorf("%w: invalid end page %q", ErrInvalidPageRange, eStr)
				}
				end = v
			}

			if start > end {
				return nil, fmt.Errorf("%w: reversed range %d-%d", ErrInvalidPageRange, start, end)
			}
			if start > totalPages {
				return nil, fmt.Errorf("%w: page %d exceeds document page count %d", ErrInvalidPageRange, start, totalPages)
			}
			if end > totalPages {
				end = totalPages
			}
			for p := start; p <= end; p++ {
				if err := addPage(p); err != nil {
					return nil, err
				}
			}
		} else {
			p, err := strconv.Atoi(tok)
			if err != nil || p < 1 || p > totalPages {
				return nil, fmt.Errorf("%w: page %q out of range 1..%d", ErrInvalidPageRange, tok, totalPages)
			}
			if err := addPage(p); err != nil {
				return nil, err
			}
		}
	}

	if len(out) == 0 {
		return nil, fmt.Errorf("%w: specification %q selected 0 pages", ErrInvalidPageRange, spec)
	}
	return out, nil
}

// NUpLayout describes the computed sheet geometry and ordered cell rectangles for N-up imposition.
type NUpLayout struct {
	Cols           int
	Rows           int
	SheetWidth     int
	SheetHeight    int
	SheetLandscape bool
	MarginPx       int
	GutterPx       int
	BorderPx       int
	Cells          []image.Rectangle // Ordered according to NUpOrder (length = Cols * Rows)
}

// ComputeNUpLayout computes the exact grid, sheet orientation, margins, gutters,
// and ordered cell rectangles for N-up imposition (N in {1, 2, 4, 6, 9, 16}).
func ComputeNUpLayout(baseW, baseH, dpi, nup int, inputLandscape bool, order NUpOrder, orientation string) (NUpLayout, error) {
	if baseW <= 0 || baseH <= 0 {
		return NUpLayout{}, fmt.Errorf("%w: base %dx%d", ErrInvalidDimensions, baseW, baseH)
	}
	if dpi <= 0 {
		dpi = 300
	}
	// Ensure baseW <= baseH (portrait base dimensions).
	if baseW > baseH {
		baseW, baseH = baseH, baseW
	}

	var cols, rows int
	var sheetLandscape bool
	switch nup {
	case 0, 1:
		cols, rows, sheetLandscape = 1, 1, inputLandscape
	case 2:
		if inputLandscape {
			cols, rows, sheetLandscape = 1, 2, false
		} else {
			cols, rows, sheetLandscape = 2, 1, true
		}
	case 4:
		cols, rows, sheetLandscape = 2, 2, inputLandscape
	case 6:
		if inputLandscape {
			cols, rows, sheetLandscape = 2, 3, false
		} else {
			cols, rows, sheetLandscape = 3, 2, true
		}
	case 9:
		cols, rows, sheetLandscape = 3, 3, inputLandscape
	case 16:
		cols, rows, sheetLandscape = 4, 4, inputLandscape
	default:
		return NUpLayout{}, fmt.Errorf("%w: %d (allowed: 1, 2, 4, 6, 9, 16)", ErrInvalidNUp, nup)
	}

	switch strings.ToLower(strings.TrimSpace(orientation)) {
	case OrientationPortrait:
		sheetLandscape = false
		if cols > rows {
			cols, rows = rows, cols
		}
	case OrientationLandscape:
		sheetLandscape = true
		if rows > cols {
			cols, rows = rows, cols
		}
	}

	sheetW, sheetH := baseW, baseH
	if sheetLandscape {
		sheetW, sheetH = baseH, baseW
	}
	if err := ValidateDimensions(sheetW, sheetH, dpi); err != nil {
		return NUpLayout{}, err
	}

	// Printable margin: 4.23 mm (1/6 in); gutter: ~2 mm (0.08 in), safely clamped for small canvases.
	marginPx := int(math.Round(4.23 / 25.4 * float64(dpi)))
	gutterPx := int(math.Round(0.08 * float64(dpi)))
	minDim := sheetW
	if sheetH < minDim {
		minDim = sheetH
	}
	if maxM := minDim / 16; marginPx > maxM {
		marginPx = maxM
	}
	if maxG := minDim / 32; gutterPx > maxG {
		gutterPx = maxG
	}

	printableW := sheetW - 2*marginPx
	printableH := sheetH - 2*marginPx
	cellW := (printableW - (cols-1)*gutterPx) / cols
	cellH := (printableH - (rows-1)*gutterPx) / rows
	if cellW <= 0 || cellH <= 0 {
		return NUpLayout{}, fmt.Errorf("%w: N-up cells degenerate (%dx%d)", ErrInvalidDimensions, cellW, cellH)
	}

	borderPx := int(math.Round(float64(dpi) / 144.0)) // 0.5 pt
	if borderPx < 1 {
		borderPx = 1
	} else if borderPx > 2 {
		borderPx = 2
	}

	totalCells := cols * rows
	cells := make([]image.Rectangle, totalCells)
	for i := 0; i < totalCells; i++ {
		col, row := nupCellCoord(i, cols, rows, order)
		x0 := marginPx + col*(cellW+gutterPx)
		y0 := marginPx + row*(cellH+gutterPx)
		cells[i] = image.Rect(x0, y0, x0+cellW, y0+cellH)
	}

	return NUpLayout{
		Cols:           cols,
		Rows:           rows,
		SheetWidth:     sheetW,
		SheetHeight:    sheetH,
		SheetLandscape: sheetLandscape,
		MarginPx:       marginPx,
		GutterPx:       gutterPx,
		BorderPx:       borderPx,
		Cells:          cells,
	}, nil
}

func nupCellCoord(index, cols, rows int, order NUpOrder) (col, row int) {
	switch order {
	case OrderRLTD:
		col = (cols - 1) - (index % cols)
		row = index / cols
	case OrderTDLR:
		row = index % rows
		col = index / rows
	case OrderTDRL:
		row = index % rows
		col = (cols - 1) - (index / rows)
	default: // OrderLRTD
		col = index % cols
		row = index / cols
	}
	return col, row
}

// ImposeNUp composes input pages onto N-up sheets (N in {1, 2, 4, 6, 9, 16}).
//
// CRITICAL F1 Double-Imposition Guard: if opts.AlreadyImposed is true OR opts.NUp <= 1,
// pages are passed through untouched at 1-up without shrinking again.
func ImposeNUp(pages []PageCanvas, opts JobOptions) ([]PageCanvas, error) {
	return imposeNUpCtx(context.Background(), pages, opts, 0)
}

func imposeNUpCtx(ctx context.Context, pages []PageCanvas, opts JobOptions, pageTimeout time.Duration) ([]PageCanvas, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(pages) == 0 {
		return nil, nil
	}
	// F1 double-imposition guard.
	if opts.AlreadyImposed || opts.NUp <= 1 {
		out := make([]PageCanvas, len(pages))
		copy(out, pages)
		return out, nil
	}
	if pages[0].Image == nil {
		return nil, fmt.Errorf("%w: nil page image", ErrCorruptStream)
	}

	b0 := pages[0].Image.Bounds()
	srcW, srcH := b0.Dx(), b0.Dy()
	inputLandscape := srcW > srcH
	dpi := effectiveDPI(pages[0].DPI, opts.TargetDPI)

	mediaName := opts.MediaName
	if mediaName == "" {
		mediaName = pages[0].MediaName
	}

	var baseW, baseH int
	if mediaName != "" {
		baseW, baseH = LookupMedia(mediaName).PixelsAtDPI(dpi)
	} else {
		baseW, baseH = srcW, srcH
	}

	layout, err := ComputeNUpLayout(baseW, baseH, dpi, opts.NUp, inputLandscape, opts.NUpOrder, opts.Orientation)
	if err != nil {
		return nil, err
	}

	scaleMode := opts.ScaleMode
	if scaleMode == "" {
		scaleMode = ScaleFit
	}

	perSheet := opts.NUp
	numSheets := (len(pages) + perSheet - 1) / perSheet
	if numSheets > MaxPagesPerJob {
		return nil, fmt.Errorf("%w: N-up imposition produces %d sheets", ErrTooManyPages, numSheets)
	}
	sheetBytes := int64(layout.SheetWidth) * int64(layout.SheetHeight) * 4
	if sheetBytes <= 0 || int64(numSheets) > MaxTotalDecodedBytes/sheetBytes {
		return nil, fmt.Errorf("%w: N-up imposition (%d sheets of %dx%d) exceeds %d bytes", ErrTotalBytesExceeded, numSheets, layout.SheetWidth, layout.SheetHeight, MaxTotalDecodedBytes)
	}

	out := make([]PageCanvas, 0, numSheets)
	borderColor := color.NRGBA{R: 0x88, G: 0x88, B: 0x88, A: 0xFF}
	var totalBytes int64

	for s := 0; s < numSheets; s++ {
		if totalBytes+sheetBytes > MaxTotalDecodedBytes {
			return nil, fmt.Errorf("%w: cumulative N-up output exceeds %d bytes", ErrTotalBytesExceeded, MaxTotalDecodedBytes)
		}
		totalBytes += sheetBytes

		var sheet PageCanvas
		err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			if err := pctx.Err(); err != nil {
				return err
			}
			sheetImg := newWhiteNRGBA(layout.SheetWidth, layout.SheetHeight)
			start := s * perSheet
			end := min(start+perSheet, len(pages))

			for idx := start; idx < end; idx++ {
				if err := pctx.Err(); err != nil {
					return err
				}
				src := pages[idx].Image
				if src == nil {
					return fmt.Errorf("%w: nil page image at index %d", ErrCorruptStream, idx)
				}
				cell := layout.Cells[idx-start]
				if err := drawScaledIntoCellCtx(pctx, sheetImg, cell, src, scaleMode); err != nil {
					return err
				}
				if opts.NUpBorder {
					strokeRect(sheetImg, cell, layout.BorderPx, borderColor)
				}
			}

			sheet = PageCanvas{
				Image:     sheetImg,
				DPI:       dpi,
				MediaName: mediaName,
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
		out = append(out, sheet)
	}
	return out, nil
}

// drawScaledIntoCellCtx renders src into dst constrained to cell according to scaleMode,
// using box-area averaging for strong downscales and bilinear filtering otherwise.
func drawScaledIntoCellCtx(ctx context.Context, dst *image.NRGBA, cell image.Rectangle, src *image.NRGBA, mode ScaleMode) error {
	sb := src.Bounds()
	srcW, srcH := sb.Dx(), sb.Dy()
	cellW, cellH := cell.Dx(), cell.Dy()
	if srcW <= 0 || srcH <= 0 || cellW <= 0 || cellH <= 0 {
		return nil
	}

	var scale float64
	switch mode {
	case ScaleFill:
		scale = math.Max(float64(cellW)/float64(srcW), float64(cellH)/float64(srcH))
	case ScaleActual:
		scale = 1.0
	default: // ScaleFit
		scale = math.Min(float64(cellW)/float64(srcW), float64(cellH)/float64(srcH))
	}

	drawW := int(math.Round(float64(srcW) * scale))
	drawH := int(math.Round(float64(srcH) * scale))
	if drawW < 1 {
		drawW = 1
	}
	if drawH < 1 {
		drawH = 1
	}

	// Center scaled page inside cell; clip strictly to cell bounds.
	offX := cell.Min.X + (cellW-drawW)/2
	offY := cell.Min.Y + (cellH-drawH)/2

	clipX0 := max(cell.Min.X, offX)
	clipY0 := max(cell.Min.Y, offY)
	clipX1 := min(cell.Max.X, offX+drawW)
	clipY1 := min(cell.Max.Y, offY+drawH)
	if clipX0 >= clipX1 || clipY0 >= clipY1 {
		return nil
	}

	invScaleX := float64(srcW) / float64(drawW)
	invScaleY := float64(srcH) / float64(drawH)
	useAreaAvg := invScaleX > 2.0 || invScaleY > 2.0

	for dy := clipY0; dy < clipY1; dy++ {
		if (dy-clipY0)&63 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		dRow := dst.Pix[dy*dst.Stride:]
		fy := float64(dy - offY)

		for dx := clipX0; dx < clipX1; dx++ {
			fx := float64(dx - offX)
			var r, g, b uint8
			if useAreaAvg {
				r, g, b = sampleBoxAvg(src, srcW, srcH, fx*invScaleX, fy*invScaleY, (fx+1)*invScaleX, (fy+1)*invScaleY)
			} else {
				sx := (fx+0.5)*invScaleX - 0.5
				sy := (fy+0.5)*invScaleY - 0.5
				r, g, b = sampleBilinear(src, srcW, srcH, sx, sy)
			}
			di := dx * 4
			dRow[di] = r
			dRow[di+1] = g
			dRow[di+2] = b
			dRow[di+3] = 0xFF
		}
	}
	return nil
}

func sampleBilinear(src *image.NRGBA, w, h int, sx, sy float64) (uint8, uint8, uint8) {
	if sx < 0 {
		sx = 0
	} else if sx > float64(w-1) {
		sx = float64(w - 1)
	}
	if sy < 0 {
		sy = 0
	} else if sy > float64(h-1) {
		sy = float64(h - 1)
	}

	x0 := int(sx)
	y0 := int(sy)
	x1 := x0 + 1
	y1 := y0 + 1
	if x1 >= w {
		x1 = w - 1
	}
	if y1 >= h {
		y1 = h - 1
	}

	wx := sx - float64(x0)
	wy := sy - float64(y0)
	w00 := (1 - wx) * (1 - wy)
	w10 := wx * (1 - wy)
	w01 := (1 - wx) * wy
	w11 := wx * wy

	r00, g00, b00 := pixelRGBWhite(src, x0, y0)
	r10, g10, b10 := pixelRGBWhite(src, x1, y0)
	r01, g01, b01 := pixelRGBWhite(src, x0, y1)
	r11, g11, b11 := pixelRGBWhite(src, x1, y1)

	r := uint8(math.Round(float64(r00)*w00 + float64(r10)*w10 + float64(r01)*w01 + float64(r11)*w11))
	g := uint8(math.Round(float64(g00)*w00 + float64(g10)*w10 + float64(g01)*w01 + float64(g11)*w11))
	b := uint8(math.Round(float64(b00)*w00 + float64(b10)*w10 + float64(b01)*w01 + float64(b11)*w11))
	return r, g, b
}

func sampleBoxAvg(src *image.NRGBA, w, h int, x0f, y0f, x1f, y1f float64) (uint8, uint8, uint8) {
	ix0 := int(math.Floor(x0f))
	iy0 := int(math.Floor(y0f))
	ix1 := int(math.Ceil(x1f))
	iy1 := int(math.Ceil(y1f))
	if ix0 < 0 {
		ix0 = 0
	}
	if iy0 < 0 {
		iy0 = 0
	}
	if ix1 > w {
		ix1 = w
	}
	if iy1 > h {
		iy1 = h
	}
	if ix0 >= ix1 {
		ix1 = ix0 + 1
		if ix1 > w {
			ix0 = w - 1
			ix1 = w
		}
	}
	if iy0 >= iy1 {
		iy1 = iy0 + 1
		if iy1 > h {
			iy0 = h - 1
			iy1 = h
		}
	}

	var sr, sg, sb, count int
	for y := iy0; y < iy1; y++ {
		row := src.Pix[y*src.Stride:]
		for x := ix0; x < ix1; x++ {
			i := x * 4
			r, g, b := compositeOverWhite(row[i], row[i+1], row[i+2], row[i+3])
			sr += int(r)
			sg += int(g)
			sb += int(b)
			count++
		}
	}
	half := count / 2
	return uint8((sr + half) / count), uint8((sg + half) / count), uint8((sb + half) / count)
}

func pixelRGBWhite(src *image.NRGBA, x, y int) (uint8, uint8, uint8) {
	i := y*src.Stride + x*4
	return compositeOverWhite(src.Pix[i], src.Pix[i+1], src.Pix[i+2], src.Pix[i+3])
}

func strokeRect(img *image.NRGBA, rect image.Rectangle, thickness int, c color.NRGBA) {
	b := img.Bounds()
	rect = rect.Intersect(b)
	if rect.Empty() || thickness <= 0 {
		return
	}
	for t := 0; t < thickness; t++ {
		topY := rect.Min.Y + t
		botY := rect.Max.Y - 1 - t
		leftX := rect.Min.X + t
		rightX := rect.Max.X - 1 - t
		if topY > botY || leftX > rightX {
			break
		}
		for x := leftX; x <= rightX; x++ {
			img.SetNRGBA(x, topY, c)
			img.SetNRGBA(x, botY, c)
		}
		for y := topY; y <= botY; y++ {
			img.SetNRGBA(leftX, y, c)
			img.SetNRGBA(rightX, y, c)
		}
	}
}
