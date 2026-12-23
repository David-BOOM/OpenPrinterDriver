package raster

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"image"
	"io"
	"time"
)

// Apple Raster / URF (UNIRAST) constants.
const (
	URFMagic          = "UNIRAST\x00"
	URFFileHeaderSize = 12
	URFPageHeaderSize = 32

	URFColorSpaceSGray      uint8 = 0
	URFColorSpaceSRGB       uint8 = 1
	URFColorSpaceCIELAB     uint8 = 2
	URFColorSpaceAdobeRGB   uint8 = 3
	URFColorSpaceDeviceGray uint8 = 4
	URFColorSpaceDeviceRGB  uint8 = 5
	URFColorSpaceDeviceCMYK uint8 = 6

	URFDuplexNone      uint8 = 0
	URFDuplexShortEdge uint8 = 1
	URFDuplexLongEdge  uint8 = 2
)

// URFPageHeader represents the 32-byte Big-Endian Apple Raster page header.
type URFPageHeader struct {
	BitsPerPixel uint8  // +0: 8, 24, 32, 48
	ColorSpace   uint8  // +1: 0=sGray, 1=sRGB, 3=AdobeRGB, 4=DeviceGray, 5=DeviceRGB, 6=DeviceCMYK
	Duplex       uint8  // +2: 0=none, 1=short-edge, 2=long-edge
	Quality      uint8  // +3: 0=default, 3=draft, 4=normal, 5=high
	MediaType    uint8  // +4: 0=auto
	InputSlot    uint8  // +5: 0=auto
	Width        uint32 // +12..+15
	Height       uint32 // +16..+19
	DPI          uint32 // +20..+23
}

// URFPage pairs a decoded URF page header with its PageCanvas.
type URFPage struct {
	Header URFPageHeader
	Canvas PageCanvas
}

// MarshalBinary serializes h into a 32-byte Big-Endian URF page header.
func (h URFPageHeader) MarshalBinary() []byte {
	var buf [URFPageHeaderSize]byte
	buf[0] = h.BitsPerPixel
	buf[1] = h.ColorSpace
	buf[2] = h.Duplex
	buf[3] = h.Quality
	buf[4] = h.MediaType
	buf[5] = h.InputSlot
	binary.BigEndian.PutUint32(buf[12:16], h.Width)
	binary.BigEndian.PutUint32(buf[16:20], h.Height)
	binary.BigEndian.PutUint32(buf[20:24], h.DPI)
	return buf[:]
}

// DecodeURFHeader parses and validates a 32-byte Big-Endian URF page header.
func DecodeURFHeader(buf []byte) (URFPageHeader, error) {
	if len(buf) != URFPageHeaderSize {
		return URFPageHeader{}, fmt.Errorf("%w: URF header length %d != %d", ErrCorruptStream, len(buf), URFPageHeaderSize)
	}
	h := URFPageHeader{
		BitsPerPixel: buf[0],
		ColorSpace:   buf[1],
		Duplex:       buf[2],
		Quality:      buf[3],
		MediaType:    buf[4],
		InputSlot:    buf[5],
		Width:        binary.BigEndian.Uint32(buf[12:16]),
		Height:       binary.BigEndian.Uint32(buf[16:20]),
		DPI:          binary.BigEndian.Uint32(buf[20:24]),
	}
	if h.Width == 0 || h.Height == 0 || h.Width > MaxPageDim || h.Height > MaxPageDim {
		return URFPageHeader{}, fmt.Errorf("%w: URF %dx%d", ErrInvalidDimensions, h.Width, h.Height)
	}
	if h.DPI == 0 || h.DPI > MaxDPI {
		return URFPageHeader{}, fmt.Errorf("%w: URF DPI %d", ErrInvalidDPI, h.DPI)
	}
	if err := validateURFColorFormat(h.BitsPerPixel, h.ColorSpace); err != nil {
		return URFPageHeader{}, err
	}
	bpl := uint64(h.Width) * uint64(h.BitsPerPixel/8)
	if bpl == 0 || bpl > MaxScanlineBytes {
		return URFPageHeader{}, fmt.Errorf("%w: URF scanline %d bytes", ErrScanlineTooLarge, bpl)
	}
	if err := ValidateDimensions(int(h.Width), int(h.Height), int(h.DPI)); err != nil {
		return URFPageHeader{}, err
	}
	return h, nil
}

func validateURFColorFormat(bpp, cs uint8) error {
	switch bpp {
	case 8:
		if cs != URFColorSpaceSGray && cs != URFColorSpaceDeviceGray {
			return fmt.Errorf("%w: URF 8bpp requires gray colorspace (got %d)", ErrCorruptStream, cs)
		}
	case 24:
		if cs != URFColorSpaceSRGB && cs != URFColorSpaceAdobeRGB && cs != URFColorSpaceDeviceRGB {
			return fmt.Errorf("%w: URF 24bpp requires RGB colorspace (got %d)", ErrCorruptStream, cs)
		}
	case 32:
		if cs != URFColorSpaceDeviceCMYK {
			return fmt.Errorf("%w: URF 32bpp requires CMYK colorspace (got %d)", ErrCorruptStream, cs)
		}
	case 48:
		if cs != URFColorSpaceSRGB && cs != URFColorSpaceAdobeRGB && cs != URFColorSpaceDeviceRGB {
			return fmt.Errorf("%w: URF 48bpp requires RGB colorspace (got %d)", ErrCorruptStream, cs)
		}
	default:
		return fmt.Errorf("%w: unsupported URF BitsPerPixel %d", ErrCorruptStream, bpp)
	}
	return nil
}

// EncodeURF encodes pages into an Apple Raster / UNIRAST stream.
// Note: URF has no 1-bit mode; ColorModeGrayscale and ColorModeBiLevel are both
// encoded as 8-bit sGray (0x00/0xFF for BiLevel). PackBits uses PackBitsURF mode.
func EncodeURF(w io.Writer, pages []PageCanvas, opts JobOptions) error {
	return encodeURFCtx(context.Background(), w, pages, opts, 0)
}

func encodeURFCtx(ctx context.Context, w io.Writer, pages []PageCanvas, opts JobOptions, pageTimeout time.Duration) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(pages) == 0 {
		return fmt.Errorf("%w: no pages to encode", ErrCorruptStream)
	}
	if len(pages) > MaxPagesPerJob {
		return fmt.Errorf("%w: %d pages", ErrTooManyPages, len(pages))
	}

	var fileHdr [URFFileHeaderSize]byte
	copy(fileHdr[0:8], URFMagic)
	binary.BigEndian.PutUint32(fileHdr[8:12], uint32(len(pages)))
	if _, err := w.Write(fileHdr[:]); err != nil {
		return err
	}

	var duplex uint8 = URFDuplexNone
	if opts.Duplex.IsHardware() {
		if opts.Duplex.IsShortEdge() {
			duplex = URFDuplexShortEdge
		} else {
			duplex = URFDuplexLongEdge
		}
	}
	quality := uint8(opts.Quality)
	if quality == 0 {
		quality = 4
	}

	for _, page := range pages {
		err := runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			if page.Image == nil {
				return fmt.Errorf("%w: nil page image", ErrCorruptStream)
			}
			b := page.Image.Bounds()
			width, height := b.Dx(), b.Dy()
			dpi := effectiveDPI(page.DPI, opts.TargetDPI)
			if err := ValidateDimensions(width, height, dpi); err != nil {
				return err
			}

			var (
				bpp     uint8
				cs      uint8
				grayImg *image.Gray
				convErr error
			)
			switch opts.ColorMode {
			case ColorModeBiLevel:
				grayImg, convErr = toBiLevelCtx(pctx, page.Image, opts.DitherMode)
				if convErr != nil {
					return convErr
				}
				bpp = 8
				cs = URFColorSpaceSGray
			case ColorModeGrayscale:
				grayImg, convErr = toGrayscaleCtx(pctx, page.Image)
				if convErr != nil {
					return convErr
				}
				bpp = 8
				cs = URFColorSpaceSGray
			default:
				bpp = 24
				cs = URFColorSpaceSRGB
			}

			hdr := URFPageHeader{
				BitsPerPixel: bpp,
				ColorSpace:   cs,
				Duplex:       duplex,
				Quality:      quality,
				Width:        uint32(width),
				Height:       uint32(height),
				DPI:          uint32(dpi),
			}
			if _, err := w.Write(hdr.MarshalBinary()); err != nil {
				return err
			}

			unitBytes := int(bpp / 8)
			bytesPerLine := width * unitBytes
			img := page.Image
			return encodePackBitsPageCtx(pctx, w, height, bytesPerLine, unitBytes, PackBitsURF, func(y int, dst []byte) {
				if bpp == 8 {
					copy(dst, grayImg.Pix[y*grayImg.Stride:y*grayImg.Stride+width])
					return
				}
				sRow := img.Pix[y*img.Stride:]
				for x := 0; x < width; x++ {
					si := x * 4
					r, g, bl := compositeOverWhite(sRow[si], sRow[si+1], sRow[si+2], sRow[si+3])
					di := x * 3
					dst[di] = r
					dst[di+1] = g
					dst[di+2] = bl
				}
			})
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// DecodeURF decodes an Apple Raster / UNIRAST stream into PageCanvases.
func DecodeURF(r io.Reader) ([]PageCanvas, error) {
	return decodeURFCtx(context.Background(), r, 0)
}

func decodeURFCtx(ctx context.Context, r io.Reader, pageTimeout time.Duration) ([]PageCanvas, error) {
	urfPages, err := decodeURFWithHeadersCtx(ctx, r, pageTimeout)
	if err != nil {
		return nil, err
	}
	out := make([]PageCanvas, len(urfPages))
	for i, p := range urfPages {
		out[i] = p.Canvas
	}
	return out, nil
}

// DecodeURFWithHeaders decodes a UNIRAST stream and preserves each 32-byte page header.
// Supports URF 0x80 white-fill-to-EOL PackBits packets with strict bounds checking.
func DecodeURFWithHeaders(r io.Reader) ([]URFPage, error) {
	return decodeURFWithHeadersCtx(context.Background(), r, 0)
}

func decodeURFWithHeadersCtx(ctx context.Context, r io.Reader, pageTimeout time.Duration) ([]URFPage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	br := bufio.NewReaderSize(r, 32*1024)
	var fileHdr [URFFileHeaderSize]byte
	if _, err := io.ReadFull(br, fileHdr[:]); err != nil {
		return nil, fmt.Errorf("%w: reading URF header: %v", ErrCorruptStream, err)
	}
	if string(fileHdr[0:8]) != URFMagic {
		return nil, fmt.Errorf("%w: invalid URF magic %q", ErrInvalidFormat, string(fileHdr[0:8]))
	}
	declaredPages := binary.BigEndian.Uint32(fileHdr[8:12])
	if declaredPages > MaxPagesPerJob {
		return nil, fmt.Errorf("%w: URF declares %d pages", ErrTooManyPages, declaredPages)
	}

	var (
		pages       []URFPage
		pageHdrBuf  [URFPageHeaderSize]byte
		totalMemory int64
	)

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if declaredPages > 0 && uint32(len(pages)) >= declaredPages {
			break
		}
		if declaredPages == 0 {
			if _, err := br.Peek(1); err != nil {
				if err == io.EOF {
					break
				}
				return nil, fmt.Errorf("%w: %v", ErrCorruptStream, err)
			}
		}
		if len(pages) >= MaxPagesPerJob {
			return nil, fmt.Errorf("%w: limit %d", ErrTooManyPages, MaxPagesPerJob)
		}
		if _, err := io.ReadFull(br, pageHdrBuf[:]); err != nil {
			return nil, fmt.Errorf("%w: truncated URF page header %d: %v", ErrCorruptStream, len(pages)+1, err)
		}

		hdr, err := DecodeURFHeader(pageHdrBuf[:])
		if err != nil {
			return nil, err
		}

		w, h := int(hdr.Width), int(hdr.Height)
		pageBytes := int64(w) * int64(h) * 4
		if totalMemory+pageBytes > MaxTotalDecodedBytes {
			return nil, fmt.Errorf("%w: cumulative decoded size exceeds %d bytes", ErrTotalBytesExceeded, MaxTotalDecodedBytes)
		}
		totalMemory += pageBytes

		rowStride := w * 4
		initRows := min(h, 64)
		var pix []byte
		unitBytes := int(hdr.BitsPerPixel / 8)
		bytesPerLine := w * unitBytes

		err = runWithPageTimeout(ctx, pageTimeout, func(pctx context.Context) error {
			return decodePackBitsPageCtx(pctx, br, h, bytesPerLine, unitBytes, PackBitsURF, func(y, repeat int, row []byte) {
				need := (y + repeat) * rowStride
				if cap(pix) < need {
					newCap := cap(pix) * 2
					if newCap == 0 {
						newCap = initRows * rowStride
					}
					if newCap < need {
						newCap = need
					}
					maxCap := h * rowStride
					if newCap > maxCap {
						newCap = maxCap
					}
					grown := make([]byte, len(pix), newCap)
					copy(grown, pix)
					pix = grown
				}
				pix = pix[:need]
				tmp := image.NRGBA{Pix: pix, Stride: rowStride, Rect: image.Rect(0, 0, w, y+repeat)}
				decodeURFRowToNRGBA(&tmp, y, w, hdr.BitsPerPixel, row)
				if repeat > 1 {
					srcLine := pix[y*rowStride : y*rowStride+rowStride]
					for k := 1; k < repeat; k++ {
						copy(pix[(y+k)*rowStride:(y+k)*rowStride+rowStride], srcLine)
					}
				}
			})
		})
		if err != nil {
			return nil, err
		}

		img := &image.NRGBA{
			Pix:    pix,
			Stride: rowStride,
			Rect:   image.Rect(0, 0, w, h),
		}

		pages = append(pages, URFPage{
			Header: hdr,
			Canvas: PageCanvas{
				Image: img,
				DPI:   int(hdr.DPI),
			},
		})
	}

	if len(pages) == 0 {
		return nil, fmt.Errorf("%w: URF stream contains 0 pages", ErrCorruptStream)
	}
	return pages, nil
}

func decodeURFRowToNRGBA(img *image.NRGBA, y, width int, bpp uint8, row []byte) {
	dst := img.Pix[y*img.Stride:]
	switch bpp {
	case 8:
		for x := 0; x < width; x++ {
			v := row[x]
			di := x * 4
			dst[di], dst[di+1], dst[di+2], dst[di+3] = v, v, v, 0xFF
		}
	case 24:
		for x := 0; x < width; x++ {
			si := x * 3
			di := x * 4
			dst[di], dst[di+1], dst[di+2], dst[di+3] = row[si], row[si+1], row[si+2], 0xFF
		}
	case 32:
		for x := 0; x < width; x++ {
			si := x * 4
			c, m, yel, k := int(row[si]), int(row[si+1]), int(row[si+2]), int(row[si+3])
			invK := 255 - k
			di := x * 4
			dst[di] = uint8((255 - c) * invK / 255)
			dst[di+1] = uint8((255 - m) * invK / 255)
			dst[di+2] = uint8((255 - yel) * invK / 255)
			dst[di+3] = 0xFF
		}
	case 48:
		for x := 0; x < width; x++ {
			si := x * 6
			di := x * 4
			dst[di], dst[di+1], dst[di+2], dst[di+3] = row[si], row[si+2], row[si+4], 0xFF
		}
	}
}
