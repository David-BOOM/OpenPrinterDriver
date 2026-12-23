package raster

import (
	"context"
	"fmt"
	"io"
)

// ProcessResult reports the effective output parameters and required downstream
// IPP job attribute overrides produced by Process (enforcing F1-F5 invariants).
type ProcessResult struct {
	PageCount               int    // Total output pages written (including duplex blank pad & unrolled copies)
	InputPageCount          int    // Total input pages decoded before page-range / imposition
	OutputFormat            string // Effective output MIME format
	DownstreamNUp           int    // Always 1 to prevent double-imposition (F1)
	DownstreamCopies        int    // 1 if unrolled in software, else requested copies (F5)
	DownstreamColorMode     string // Exact IPP print-color-mode ("color", "monochrome", "bi-level") (F3)
	DownstreamSides         string // Exact IPP sides ("one-sided", "two-sided-long-edge", "two-sided-short-edge")
	EffectiveDPI            int    // Effective output DPI encoded
	RemoveLastOddSheet      bool   // True for manual duplex when odd page count leaves a single-sided final sheet
	ManualDuplexTotalPasses int    // 2 when manual duplex is active, else 1
}

// Process runs the full pure-Go raster pipeline end-to-end:
//
//	decode -> page ranges -> N-up imposition (with F1 double-imposition guard)
//	-> color/grayscale/1-bit B&W conversion (F2/F3)
//	-> duplex sheet-back transform & odd-page padding or manual duplex split (F4)
//	-> software copy unrolling when needed (F5)
//	-> target PDL encoding (PWG Raster / URF / PCLm / PCL 5e)
func Process(ctx context.Context, input io.Reader, inputFormat string, opts JobOptions, output io.Writer) (ProcessResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	if opts.Copies < 0 || opts.Copies > MaxCopiesPerJob {
		return ProcessResult{}, fmt.Errorf("%w: %d (allowed 1..%d)", ErrInvalidCopies, opts.Copies, MaxCopiesPerJob)
	}

	opts = normalizeJobOptions(opts)
	if opts.TargetDPI > MaxDPI {
		return ProcessResult{}, fmt.Errorf("%w: %d", ErrInvalidDPI, opts.TargetDPI)
	}
	pageTimeout := defaultPerPageTimeout

	// 1. Decode incoming stream (with per-page 30s deadline cap & cancellation).
	pages, err := decodeInputCtx(ctx, input, inputFormat, opts, pageTimeout)
	if err != nil {
		return ProcessResult{}, err
	}
	if len(pages) == 0 {
		return ProcessResult{}, fmt.Errorf("%w: decoded 0 pages", ErrCorruptStream)
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	res := ProcessResult{
		InputPageCount:          len(pages),
		OutputFormat:            opts.OutputFormat,
		DownstreamNUp:           1, // F1 invariant: downstream printer must never re-impose
		DownstreamCopies:        1,
		DownstreamSides:         string(DuplexSimplex),
		ManualDuplexTotalPasses: 1,
	}

	// 2. Page range selection.
	if opts.PageRanges != "" {
		selectedIdx, err := ParsePageRanges(opts.PageRanges, len(pages))
		if err != nil {
			return ProcessResult{}, err
		}
		filtered := make([]PageCanvas, len(selectedIdx))
		for i, pageNum := range selectedIdx {
			filtered[i] = pages[pageNum-1]
		}
		pages = filtered
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	// 3. Software N-up imposition (F1 double-imposition guard inside imposeNUpCtx).
	if !opts.AlreadyImposed && opts.NUp > 1 {
		pages, err = imposeNUpCtx(ctx, pages, opts, pageTimeout)
		if err != nil {
			return ProcessResult{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	// 4. Color / Grayscale / 1-bit B&W conversion (F2 & F3) with per-page 30s deadline.
	switch opts.ColorMode {
	case ColorModeGrayscale:
		for i := range pages {
			err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
				img, convErr := toGrayscaleNRGBACtx(pctx, pages[i].Image)
				if convErr != nil {
					return convErr
				}
				pages[i].Image = img
				return nil
			})
			if err != nil {
				return ProcessResult{}, err
			}
		}
		// F3 invariant: always pair grayscale with IPP print-color-mode=monochrome.
		res.DownstreamColorMode = "monochrome"
	case ColorModeBiLevel:
		for i := range pages {
			err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
				bw, convErr := toBiLevelCtx(pctx, pages[i].Image, opts.DitherMode)
				if convErr != nil {
					return convErr
				}
				img, convErr := grayToNRGBACtx(pctx, bw)
				if convErr != nil {
					return convErr
				}
				pages[i].Image = img
				return nil
			})
			if err != nil {
				return ProcessResult{}, err
			}
		}
		if opts.SupportsBlack1 && opts.OutputFormat == FormatPWGRaster {
			res.DownstreamColorMode = "bi-level"
		} else {
			res.DownstreamColorMode = "monochrome"
		}
	default:
		res.DownstreamColorMode = "color"
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	// 5. Duplex transform / odd-page padding / guided manual duplex split (F4).
	// Runs BEFORE software copy unrolling so Copy 2 never prints on the back of Copy 1's odd final sheet!
	switch {
	case opts.Duplex.IsHardware():
		pages = ApplyHardwareDuplex(pages, opts.Duplex, opts.SheetBack)
		res.DownstreamSides = string(opts.Duplex)
	case opts.Duplex.IsManual():
		oddPass, evenPass, removeLast := SplitManualDuplexWithOptions(pages, opts.Duplex.IsShortEdge(), opts.ManualReverseEven)
		res.RemoveLastOddSheet = removeLast
		res.ManualDuplexTotalPasses = 2
		res.DownstreamSides = string(DuplexSimplex)
		if opts.ManualDuplexPass == 2 {
			pages = evenPass
		} else {
			pages = oddPass
		}
	default:
		for i := range pages {
			pages[i].CrossFeedTransform = 1
			pages[i].FeedTransform = 1
		}
		res.DownstreamSides = string(DuplexSimplex)
	}
	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	// Handle empty even pass in manual duplex (e.g., 1-page document pass 2).
	if len(pages) == 0 {
		res.PageCount = 0
		res.EffectiveDPI = opts.TargetDPI
		return res, nil
	}

	// 6. Copy handling & software copy unrolling (F5 invariant).
	// Raster header NumCopies is ALWAYS 1; unroll copies here whenever hardware copies
	// are unavailable or insufficient.
	copies := opts.Copies
	if copies <= 1 {
		res.DownstreamCopies = 1
	} else {
		needsUnroll := opts.HardwareCopiesMax <= 1 || copies > opts.HardwareCopiesMax || opts.OutputFormat == FormatPCL5e || opts.Duplex.IsManual()
		if needsUnroll {
			unrolled, err := unrollCopies(pages, copies, opts.Collate, opts.Duplex.IsHardware())
			if err != nil {
				return ProcessResult{}, err
			}
			pages = unrolled
			res.DownstreamCopies = 1
		} else {
			res.DownstreamCopies = copies
		}
	}

	if err := ctx.Err(); err != nil {
		return ProcessResult{}, err
	}

	// 7. Encode to target PDL (with per-page 30s deadline cap & cancellation).
	switch opts.OutputFormat {
	case FormatPWGRaster:
		err = encodePWGCtx(ctx, output, pages, opts, pageTimeout)
	case FormatURF:
		err = encodeURFCtx(ctx, output, pages, opts, pageTimeout)
	case FormatPCLm:
		err = encodePCLmCtx(ctx, output, pages, opts, pageTimeout)
	case FormatPCL5e:
		err = encodePCL5eCtx(ctx, output, pages, opts, pageTimeout)
	default:
		return ProcessResult{}, fmt.Errorf("%w: output format %q", ErrInvalidFormat, opts.OutputFormat)
	}
	if err != nil {
		return ProcessResult{}, err
	}

	res.PageCount = len(pages)
	res.EffectiveDPI = effectiveDPI(pages[0].DPI, opts.TargetDPI)
	return res, nil
}

func normalizeJobOptions(opts JobOptions) JobOptions {
	if opts.OutputFormat == "" {
		opts.OutputFormat = FormatPWGRaster
	} else {
		opts.OutputFormat = normalizeMIME(opts.OutputFormat)
	}
	if opts.ColorMode == "" {
		opts.ColorMode = ColorModeAuto
	}
	if opts.DitherMode == "" {
		opts.DitherMode = DitherFloydSteinberg
	}
	if opts.Duplex == "" {
		opts.Duplex = DuplexSimplex
	}
	if opts.SheetBack == "" {
		opts.SheetBack = SheetBackNormal
	}
	if opts.ScaleMode == "" {
		opts.ScaleMode = ScaleFit
	}
	if opts.NUpOrder == "" {
		opts.NUpOrder = OrderLRTD
	}
	if opts.Orientation == "" {
		opts.Orientation = OrientationAuto
	}
	if opts.Copies <= 0 {
		opts.Copies = 1
	}
	if opts.Quality == 0 {
		opts.Quality = 4
	}
	return opts
}

func unrollCopies(pages []PageCanvas, copies int, collate, isHardwareDuplex bool) ([]PageCanvas, error) {
	if copies < 1 || copies > MaxCopiesPerJob {
		return nil, fmt.Errorf("%w: copies %d out of range 1..%d", ErrInvalidCopies, copies, MaxCopiesPerJob)
	}
	if len(pages) == 0 {
		return nil, nil
	}
	if copies > MaxPagesPerJob/len(pages) {
		return nil, fmt.Errorf("%w: unrolling %d copies of %d pages exceeds %d", ErrTooManyPages, copies, len(pages), MaxPagesPerJob)
	}
	total := len(pages) * copies
	out := make([]PageCanvas, 0, total)
	if collate {
		for c := 0; c < copies; c++ {
			out = append(out, pages...)
		}
		return out, nil
	}
	// Uncollated: repeat per physical sheet (2 pages per sheet in hardware duplex, 1 in simplex).
	step := 1
	if isHardwareDuplex {
		step = 2
	}
	for i := 0; i < len(pages); i += step {
		end := i + step
		if end > len(pages) {
			end = len(pages)
		}
		for c := 0; c < copies; c++ {
			out = append(out, pages[i:end]...)
		}
	}
	return out, nil
}
