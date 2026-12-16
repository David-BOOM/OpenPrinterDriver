package raster

import "image"

// FlipHorizontal mirrors src left-to-right (CrossFeedTransform = -1, FeedTransform = +1).
func FlipHorizontal(src *image.NRGBA) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		sRow := src.Pix[y*src.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for x := 0; x < w; x++ {
			si := (w - 1 - x) * 4
			di := x * 4
			dRow[di] = sRow[si]
			dRow[di+1] = sRow[si+1]
			dRow[di+2] = sRow[si+2]
			dRow[di+3] = sRow[si+3]
		}
	}
	return dst
}

// FlipVertical mirrors src top-to-bottom (CrossFeedTransform = +1, FeedTransform = -1).
func FlipVertical(src *image.NRGBA) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	rowBytes := w * 4
	for y := 0; y < h; y++ {
		sOff := (h - 1 - y) * src.Stride
		dOff := y * dst.Stride
		copy(dst.Pix[dOff:dOff+rowBytes], src.Pix[sOff:sOff+rowBytes])
	}
	return dst
}

// Rotate180 rotates src by 180 degrees (CrossFeedTransform = -1, FeedTransform = -1).
func Rotate180(src *image.NRGBA) *image.NRGBA {
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		sRow := src.Pix[(h-1-y)*src.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for x := 0; x < w; x++ {
			si := (w - 1 - x) * 4
			di := x * 4
			dRow[di] = sRow[si]
			dRow[di+1] = sRow[si+1]
			dRow[di+2] = sRow[si+2]
			dRow[di+3] = sRow[si+3]
		}
	}
	return dst
}

// SheetBackTransforms returns the exact PWG 5102.4 (CrossFeedTransform, FeedTransform)
// sign pair (+1 or -1) required for even-numbered (back-side) duplex sheets.
//
// Exact 4-mode matrix:
//   - normal (DM1):        long-edge (+1,+1), short-edge (+1,+1)
//   - rotated (DM3):       long-edge (-1,-1) [180°], short-edge (+1,+1)
//   - flipped (DM2):       long-edge (+1,-1) [FlipY], short-edge (-1,+1) [FlipX]
//   - manual-tumble (DM4): long-edge (+1,+1), short-edge (-1,-1) [180°]
func SheetBackTransforms(mode DuplexMode, sheetBack SheetBackMode) (crossFeed, feed int32) {
	shortEdge := mode.IsShortEdge()
	switch sheetBack {
	case SheetBackRotated:
		if shortEdge {
			return 1, 1
		}
		return -1, -1
	case SheetBackFlipped:
		if shortEdge {
			return -1, 1
		}
		return 1, -1
	case SheetBackManualTumble:
		if shortEdge {
			return -1, -1
		}
		return 1, 1
	default: // SheetBackNormal
		return 1, 1
	}
}

// ApplyHardwareDuplex applies the F4 duplex invariants to pages:
//  1. If len(pages) is odd, appends 1 blank opaque-white page matching the last page's
//     geometry so every physical duplex sheet has an explicit front and back.
//  2. Applies the exact 4-mode SheetBackMode pixel transform to every even (back-side)
//     page and records CrossFeedTransform / FeedTransform on all pages.
func ApplyHardwareDuplex(pages []PageCanvas, mode DuplexMode, sheetBack SheetBackMode) []PageCanvas {
	if len(pages) == 0 {
		return nil
	}
	out := make([]PageCanvas, len(pages), len(pages)+1)
	copy(out, pages)

	if !mode.IsHardware() {
		for i := range out {
			out[i].CrossFeedTransform = 1
			out[i].FeedTransform = 1
		}
		return out
	}

	// F4 invariant: pad odd total page count with 1 blank white back sheet.
	if len(out)%2 == 1 {
		last := out[len(out)-1]
		w, h := 1, 1
		if last.Image != nil {
			b := last.Image.Bounds()
			w, h = b.Dx(), b.Dy()
		}
		out = append(out, PageCanvas{
			Image:     newWhiteNRGBA(w, h),
			DPI:       last.DPI,
			MediaName: last.MediaName,
		})
	}

	backCF, backF := SheetBackTransforms(mode, sheetBack)

	for i := range out {
		if i%2 == 0 {
			out[i].CrossFeedTransform = 1
			out[i].FeedTransform = 1
			continue
		}

		out[i].CrossFeedTransform = backCF
		out[i].FeedTransform = backF
		if out[i].Image == nil {
			continue
		}
		switch {
		case backCF == -1 && backF == -1:
			out[i].Image = Rotate180(out[i].Image)
		case backCF == -1 && backF == 1:
			out[i].Image = FlipHorizontal(out[i].Image)
		case backCF == 1 && backF == -1:
			out[i].Image = FlipVertical(out[i].Image)
		}
	}
	return out
}

// SplitManualDuplex splits a document into Pass 1 (odd pages: 1, 3, 5...) and
// Pass 2 (even pages: 2, 4, 6...) for guided manual duplex on simplex printers.
//
// When total page count is odd, removeLastOddSheet is true so the UI/user removes
// the trailing single-sided sheet before re-feeding the stack. When shortEdge is true,
// Pass 2 pages are rotated 180 degrees so a single consistent stack flip yields
// short-edge (notepad) binding.
func SplitManualDuplex(pages []PageCanvas, shortEdge bool) (oddPass, evenPass []PageCanvas, removeLastOddSheet bool) {
	if len(pages) == 0 {
		return nil, nil, false
	}

	removeLastOddSheet = len(pages)%2 == 1
	oddPass = make([]PageCanvas, 0, (len(pages)+1)/2)
	evenPass = make([]PageCanvas, 0, len(pages)/2)

	for i, p := range pages {
		p.CrossFeedTransform = 1
		p.FeedTransform = 1
		if i%2 == 0 {
			oddPass = append(oddPass, p)
		} else {
			if shortEdge && p.Image != nil {
				p.Image = Rotate180(p.Image)
			}
			evenPass = append(evenPass, p)
		}
	}
	return oddPass, evenPass, removeLastOddSheet
}

// SplitManualDuplexWithOptions extends SplitManualDuplex with optional Pass 2 reversal
// for straight-path rear paper trays.
func SplitManualDuplexWithOptions(pages []PageCanvas, shortEdge, reverseEven bool) (oddPass, evenPass []PageCanvas, removeLastOddSheet bool) {
	oddPass, evenPass, removeLastOddSheet = SplitManualDuplex(pages, shortEdge)
	if reverseEven && len(evenPass) > 1 {
		for i, j := 0, len(evenPass)-1; i < j; i, j = i+1, j-1 {
			evenPass[i], evenPass[j] = evenPass[j], evenPass[i]
		}
	}
	return oddPass, evenPass, removeLastOddSheet
}
