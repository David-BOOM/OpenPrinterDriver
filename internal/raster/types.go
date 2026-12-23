package raster

import (
	"context"
	"errors"
	"fmt"
	"image"
	"math"
	"strings"
	"time"
)

// Hard safety limits enforced across all decoders, transforms, and encoders
// to prevent OOM, integer overflow, or print-bomb attacks (PLAN.md §3 S7).
const (
	MaxPageDim            = 15000
	MaxDPI                = 1200
	MaxScanlineBytes      = 32 << 20  // 32 MiB per uncompressed scanline
	MaxPagesPerJob        = 1000      // S7 max pages per job
	MaxCopiesPerJob       = 999       // S7 max copies per job
	MaxTotalDecodedBytes  = 512 << 20 // 512 MiB total decoded pixels per job
	DefaultPerPageTimeout = 30 * time.Second
)

// defaultPerPageTimeout is a package-internal hook defaulting to DefaultPerPageTimeout
// so unit tests can exercise per-page deadline enforcement without sleeping 30s.
var defaultPerPageTimeout = DefaultPerPageTimeout

// Canonical MIME document formats handled by internal/raster.
const (
	FormatPWGRaster = "image/pwg-raster"
	FormatURF       = "image/urf"
	FormatPCLm      = "application/PCLm"
	FormatPCL5e     = "application/vnd.hp-PCL"
	FormatPNG       = "image/png"
	FormatJPEG      = "image/jpeg"
	FormatTextPlain = "text/plain"
	FormatPDF       = "application/pdf"
)

// Sentinel errors returned by internal/raster.
var (
	ErrInvalidDimensions        = errors.New("raster: page dimensions out of bounds")
	ErrInvalidDPI               = errors.New("raster: DPI out of bounds")
	ErrScanlineTooLarge         = errors.New("raster: scanline exceeds maximum byte limit")
	ErrTooManyPages             = errors.New("raster: job exceeds maximum page count")
	ErrTotalBytesExceeded       = errors.New("raster: decoded job exceeds memory limit")
	ErrInvalidFormat            = errors.New("raster: unsupported document format")
	ErrCorruptStream            = errors.New("raster: malformed or truncated raster stream")
	ErrInvalidPackBits          = errors.New("raster: invalid PackBits stream")
	ErrInvalidPageRange         = errors.New("raster: invalid page range specification")
	ErrInvalidNUp               = errors.New("raster: unsupported N-up value")
	ErrInvalidCopies            = errors.New("raster: copy count out of bounds")
	ErrPDFRasterizerUnavailable = errors.New("raster: direct PDF rasterizer unavailable in lean build; print via OS IPP queue or build with -tags pdfium")
)

// ColorMode selects color processing and output color space.
type ColorMode string

const (
	ColorModeAuto      ColorMode = "auto"
	ColorModeColor     ColorMode = "color"
	ColorModeGrayscale ColorMode = "grayscale"
	ColorModeBiLevel   ColorMode = "bi-level"
)

// ParseColorMode normalizes IPP, CLI, or UI color mode strings.
func ParseColorMode(s string) ColorMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "color", "rgb", "srgb":
		return ColorModeColor
	case "grayscale", "gray", "grey", "monochrome", "mono":
		return ColorModeGrayscale
	case "bi-level", "bilevel", "bw", "b&w", "black1", "black_1", "1bit":
		return ColorModeBiLevel
	default:
		return ColorModeAuto
	}
}

// DitherMode selects 1-bit bi-level quantization algorithm.
type DitherMode string

const (
	DitherFloydSteinberg DitherMode = "floyd-steinberg"
	DitherOrderedBayer   DitherMode = "bayer"
	DitherThreshold      DitherMode = "threshold"
)

// DuplexMode selects one-sided, hardware two-sided, or guided manual two-sided printing.
type DuplexMode string

const (
	DuplexSimplex         DuplexMode = "one-sided"
	DuplexLongEdge        DuplexMode = "two-sided-long-edge"
	DuplexShortEdge       DuplexMode = "two-sided-short-edge"
	DuplexManualLongEdge  DuplexMode = "manual-long-edge"
	DuplexManualShortEdge DuplexMode = "manual-short-edge"
)

// IsHardware reports whether m is automatic hardware duplex.
func (m DuplexMode) IsHardware() bool {
	return m == DuplexLongEdge || m == DuplexShortEdge
}

// IsManual reports whether m is guided two-pass manual duplex.
func (m DuplexMode) IsManual() bool {
	return m == DuplexManualLongEdge || m == DuplexManualShortEdge
}

// IsShortEdge reports whether m binds along the short edge (tumble).
func (m DuplexMode) IsShortEdge() bool {
	return m == DuplexShortEdge || m == DuplexManualShortEdge
}

// SheetBackMode represents PWG 5102.4 pwg-raster-document-sheet-back / URF DM1-DM4.
type SheetBackMode string

const (
	SheetBackNormal       SheetBackMode = "normal"
	SheetBackFlipped      SheetBackMode = "flipped"
	SheetBackRotated      SheetBackMode = "rotated"
	SheetBackManualTumble SheetBackMode = "manual-tumble"
)

// ParseSheetBack normalizes PWG sheet-back keywords and URF DM1-DM4 tokens.
func ParseSheetBack(s string) SheetBackMode {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "flipped", "dm2":
		return SheetBackFlipped
	case "rotated", "dm3":
		return SheetBackRotated
	case "manual-tumble", "dm4":
		return SheetBackManualTumble
	default:
		return SheetBackNormal
	}
}

// ScaleMode controls how source pages scale inside N-up cells or target sheets.
type ScaleMode string

const (
	ScaleFit    ScaleMode = "fit"
	ScaleFill   ScaleMode = "fill"
	ScaleActual ScaleMode = "actual"
)

// NUpOrder controls cell placement order on an N-up imposed sheet (PWG 5100.3).
type NUpOrder string

const (
	OrderLRTD NUpOrder = "lrtb"
	OrderRLTD NUpOrder = "rltb"
	OrderTDLR NUpOrder = "tblr"
	OrderTDRL NUpOrder = "tbrl"
)

// Orientation constants for JobOptions.Orientation.
const (
	OrientationAuto      = "auto"
	OrientationPortrait  = "portrait"
	OrientationLandscape = "landscape"
)

// JobOptions controls document decoding, imposition, color conversion, duplexing,
// copy handling, and target PDL encoding.
type JobOptions struct {
	ColorMode         ColorMode
	DitherMode        DitherMode
	Duplex            DuplexMode
	SheetBack         SheetBackMode
	NUp               int      // 1, 2, 4, 6, 9, 16
	NUpBorder         bool     // Draw subtle cell border on populated N-up cells
	NUpOrder          NUpOrder // Reading order for N-up cells
	ScaleMode         ScaleMode
	Orientation       string // "auto", "portrait", "landscape"
	PageRanges        string // e.g. "1-3,5,7-9"
	Copies            int    // Requested copy count (<=0 treated as 1)
	Collate           bool   // Collated copy ordering when unrolling in software
	TargetDPI         int    // Target output DPI (e.g. 300, 600; <=0 defaults to 300)
	MediaName         string // A4, Letter, Legal, A5, 4x6, or PWG media name
	Quality           int    // 3=Draft, 4=Normal, 5=High (0 defaults to 4)
	OutputFormat      string // image/pwg-raster, image/urf, application/PCLm, application/vnd.hp-PCL
	SupportsBlack1    bool   // True only if target printer advertises PWG black_1
	HardwareDuplex    bool   // True if target printer supports hardware duplex
	HardwareCopiesMax int    // Max copies supported by printer (<=1 triggers software unrolling)
	AlreadyImposed    bool   // CRITICAL F1 double-imposition guard: skip N-up when true

	// Optional codec & manual-duplex tuning (zero values use safe defaults).
	PCLmStripHeight   int  // Strip height in scanlines (power of 2 >= 16; default 16)
	PCLmUseJPEG       bool // Use DCTDecode JPEG for color PCLm strips instead of FlateDecode
	ManualDuplexPass  int  // 0 or 1 = odd pass, 2 = even pass (when Duplex is manual)
	ManualReverseEven bool // Reverse pass 2 order for straight-path rear trays
}

// PageCanvas holds a decoded or transformed raster page in 8-bit NRGBA format.
type PageCanvas struct {
	Image              *image.NRGBA
	DPI                int
	MediaName          string
	CrossFeedTransform int32 // PWG CrossFeedTransform (+1 or -1; 0 means +1)
	FeedTransform      int32 // PWG FeedTransform (+1 or -1; 0 means +1)
}

// MediaSpec defines physical dimensions and protocol codes for a standard sheet size.
type MediaSpec struct {
	Name         string
	PWGName      string
	WidthPt      uint32
	HeightPt     uint32
	WidthMM      float64
	HeightMM     float64
	PCL5PageCode int
}

// PixelsAtDPI computes exact integer pixel dimensions at the given DPI.
func (m MediaSpec) PixelsAtDPI(dpi int) (w, h int) {
	if dpi <= 0 {
		dpi = 300
	}
	w = int(math.Round(m.WidthMM * float64(dpi) / 25.4))
	h = int(math.Round(m.HeightMM * float64(dpi) / 25.4))
	return w, h
}

var (
	mediaLetter = MediaSpec{
		Name: "Letter", PWGName: "na_letter_8.5x11in",
		WidthPt: 612, HeightPt: 792, WidthMM: 215.9, HeightMM: 279.4, PCL5PageCode: 2,
	}
	mediaA4 = MediaSpec{
		Name: "A4", PWGName: "iso_a4_210x297mm",
		WidthPt: 595, HeightPt: 842, WidthMM: 210.0, HeightMM: 297.0, PCL5PageCode: 26,
	}
	mediaLegal = MediaSpec{
		Name: "Legal", PWGName: "na_legal_8.5x14in",
		WidthPt: 612, HeightPt: 1008, WidthMM: 215.9, HeightMM: 355.6, PCL5PageCode: 3,
	}
	mediaA5 = MediaSpec{
		Name: "A5", PWGName: "iso_a5_148x210mm",
		WidthPt: 420, HeightPt: 595, WidthMM: 148.0, HeightMM: 210.0, PCL5PageCode: 25,
	}
	media4x6 = MediaSpec{
		Name: "4x6", PWGName: "na_index-4x6_4x6in",
		WidthPt: 288, HeightPt: 432, WidthMM: 101.6, HeightMM: 152.4, PCL5PageCode: 71,
	}
)

// LookupMedia resolves friendly names ("A4", "Letter", "Legal", "A5", "4x6")
// and PWG 5101.1 standardized names. Defaults to Letter when empty or unknown.
func LookupMedia(name string) MediaSpec {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "a4", "iso_a4_210x297mm", "iso-a4":
		return mediaA4
	case "legal", "na_legal_8.5x14in", "na-legal":
		return mediaLegal
	case "a5", "iso_a5_148x210mm", "iso-a5":
		return mediaA5
	case "4x6", "na_index-4x6_4x6in", "4x6in", "photo4x6":
		return media4x6
	default:
		return mediaLetter
	}
}

// ValidateDimensions enforces hard width, height, DPI, and decoded-memory limits.
func ValidateDimensions(width, height, dpi int) error {
	if width <= 0 || height <= 0 || width > MaxPageDim || height > MaxPageDim {
		return fmt.Errorf("%w: %dx%d (max %d)", ErrInvalidDimensions, width, height, MaxPageDim)
	}
	if dpi < 0 || dpi > MaxDPI {
		return fmt.Errorf("%w: %d (max %d)", ErrInvalidDPI, dpi, MaxDPI)
	}
	nrgbaBytes := int64(width) * int64(height) * 4
	if nrgbaBytes > MaxTotalDecodedBytes {
		return fmt.Errorf("%w: single page %d bytes", ErrTotalBytesExceeded, nrgbaBytes)
	}
	return nil
}

// newWhiteNRGBA allocates an opaque white NRGBA canvas of size w x h.
func newWhiteNRGBA(w, h int) *image.NRGBA {
	img := image.NewNRGBA(image.Rect(0, 0, w, h))
	for i := range img.Pix {
		img.Pix[i] = 0xFF
	}
	return img
}

// effectiveDPI returns the positive DPI from page, options, or default 300.
func effectiveDPI(pageDPI, optDPI int) int {
	if optDPI > 0 {
		return optDPI
	}
	if pageDPI > 0 {
		return pageDPI
	}
	return 300
}

// runWithPageTimeout executes fn under parent capped by a per-page timeout.
// When timeout <= 0, parent is passed directly with zero timer allocation.
func runWithPageTimeout(parent context.Context, timeout time.Duration, fn func(context.Context) error) error {
	if parent == nil {
		parent = context.Background()
	}
	if err := parent.Err(); err != nil {
		return err
	}
	if timeout <= 0 {
		return fn(parent)
	}
	pctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	return fn(pctx)
}
