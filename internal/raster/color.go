package raster

import (
	"context"
	"image"
)

// bayer4x4 is the standard 4x4 Bayer ordered dithering threshold matrix (0..15).
var bayer4x4 = [4][4]int{
	{0, 8, 2, 10},
	{12, 4, 14, 6},
	{3, 11, 1, 9},
	{15, 7, 13, 5},
}

// compositeOverWhite composites a non-premultiplied NRGBA pixel over pure white (255,255,255).
func compositeOverWhite(r, g, b, a uint8) (uint8, uint8, uint8) {
	switch a {
	case 0xFF:
		return r, g, b
	case 0x00:
		return 0xFF, 0xFF, 0xFF
	default:
		ai := int(a)
		inv := 255 - ai
		ro := (int(r)*ai + 255*inv + 127) / 255
		go_ := (int(g)*ai + 255*inv + 127) / 255
		bo := (int(b)*ai + 255*inv + 127) / 255
		return uint8(ro), uint8(go_), uint8(bo)
	}
}

// bt709Luminance computes ITU-R BT.709 luminance round(0.2126*R + 0.7152*G + 0.0722*B)
// using exact fixed-point integer arithmetic.
func bt709Luminance(r, g, b uint8) uint8 {
	return uint8((2126*int(r) + 7152*int(g) + 722*int(b) + 5000) / 10000)
}

// ToGrayscale converts an NRGBA image to 8-bit grayscale using ITU-R BT.709
// luminance after compositing any alpha channel over pure white.
func ToGrayscale(src *image.NRGBA) *image.Gray {
	dst, _ := toGrayscaleCtx(context.Background(), src)
	return dst
}

func toGrayscaleCtx(ctx context.Context, src *image.NRGBA) (*image.Gray, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b := src.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewGray(image.Rect(0, 0, w, h))

	for y := 0; y < h; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		sRow := src.Pix[y*src.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for x := 0; x < w; x++ {
			si := x * 4
			r, g, bl := compositeOverWhite(sRow[si], sRow[si+1], sRow[si+2], sRow[si+3])
			dRow[x] = bt709Luminance(r, g, bl)
		}
	}
	return dst, nil
}

// ToGrayscaleNRGBA converts an NRGBA image to an opaque grayscale NRGBA image (R=G=B=Y, A=255).
func ToGrayscaleNRGBA(src *image.NRGBA) *image.NRGBA {
	dst, _ := toGrayscaleNRGBACtx(context.Background(), src)
	return dst
}

func toGrayscaleNRGBACtx(ctx context.Context, src *image.NRGBA) (*image.NRGBA, error) {
	gray, err := toGrayscaleCtx(ctx, src)
	if err != nil {
		return nil, err
	}
	return grayToNRGBACtx(ctx, gray)
}

// ToBiLevel converts an NRGBA image to crisp 1-bit B&W represented as 0x00 (black)
// and 0xFF (white) pixels in an *image.Gray using the selected DitherMode.
func ToBiLevel(src *image.NRGBA, mode DitherMode) *image.Gray {
	dst, _ := toBiLevelCtx(context.Background(), src, mode)
	return dst
}

func toBiLevelCtx(ctx context.Context, src *image.NRGBA, mode DitherMode) (*image.Gray, error) {
	gray, err := toGrayscaleCtx(ctx, src)
	if err != nil {
		return nil, err
	}
	switch mode {
	case DitherThreshold:
		return ditherThresholdCtx(ctx, gray, 128)
	case DitherOrderedBayer:
		return ditherOrderedBayerCtx(ctx, gray)
	default:
		// DitherFloydSteinberg (default)
		return ditherFloydSteinbergSerpentineCtx(ctx, gray)
	}
}

// BiLevelToNRGBA converts a 0x00/0xFF *image.Gray to an opaque *image.NRGBA.
func BiLevelToNRGBA(bw *image.Gray) *image.NRGBA {
	dst, _ := grayToNRGBACtx(context.Background(), bw)
	return dst
}

func grayToNRGBACtx(ctx context.Context, gray *image.Gray) (*image.NRGBA, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	b := gray.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewNRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		sRow := gray.Pix[y*gray.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for x := 0; x < w; x++ {
			v := sRow[x]
			di := x * 4
			dRow[di] = v
			dRow[di+1] = v
			dRow[di+2] = v
			dRow[di+3] = 0xFF
		}
	}
	return dst, nil
}

func ditherThresholdCtx(ctx context.Context, gray *image.Gray, threshold uint8) (*image.Gray, error) {
	b := gray.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		sRow := gray.Pix[y*gray.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for x := 0; x < w; x++ {
			if sRow[x] < threshold {
				dRow[x] = 0x00
			} else {
				dRow[x] = 0xFF
			}
		}
	}
	return dst, nil
}

func ditherOrderedBayerCtx(ctx context.Context, gray *image.Gray) (*image.Gray, error) {
	b := gray.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewGray(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		sRow := gray.Pix[y*gray.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		mRow := bayer4x4[y&3]
		for x := 0; x < w; x++ {
			// Centered 4x4 thresholds span 7..247 so 0 is always black,
			// 255 is always white, and 128 yields exact 50% coverage.
			thresh := uint8((mRow[x&3]*2 + 1) * 255 / 32)
			if sRow[x] < thresh {
				dRow[x] = 0x00
			} else {
				dRow[x] = 0xFF
			}
		}
	}
	return dst, nil
}

// ditherFloydSteinbergSerpentineCtx performs serpentine Floyd-Steinberg error diffusion
// (weights 7/16, 3/16, 5/16, 1/16, alternating L->R and R->L each scanline to
// eliminate diagonal worm artifacts) using O(width) scratch memory.
func ditherFloydSteinbergSerpentineCtx(ctx context.Context, gray *image.Gray) (*image.Gray, error) {
	b := gray.Bounds()
	w, h := b.Dx(), b.Dy()
	dst := image.NewGray(image.Rect(0, 0, w, h))
	if w == 0 || h == 0 {
		return dst, nil
	}

	currErr := make([]float32, w)
	nextErr := make([]float32, w)

	for y := 0; y < h; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		sRow := gray.Pix[y*gray.Stride:]
		dRow := dst.Pix[y*dst.Stride:]
		for i := range nextErr {
			nextErr[i] = 0
		}

		// Serpentine scan direction: even rows L->R, odd rows R->L.
		startX, endX, step := 0, w, 1
		if y&1 == 1 {
			startX, endX, step = w-1, -1, -1
		}

		for x := startX; x != endX; x += step {
			oldVal := float32(sRow[x]) + currErr[x]
			var newVal float32
			if oldVal < 128.0 {
				dRow[x] = 0x00
				newVal = 0.0
			} else {
				dRow[x] = 0xFF
				newVal = 255.0
			}
			errVal := oldVal - newVal

			nx := x + step
			px := x - step
			if nx >= 0 && nx < w {
				currErr[nx] += errVal * (7.0 / 16.0)
				nextErr[nx] += errVal * (1.0 / 16.0)
			}
			nextErr[x] += errVal * (5.0 / 16.0)
			if px >= 0 && px < w {
				nextErr[px] += errVal * (3.0 / 16.0)
			}
		}

		currErr, nextErr = nextErr, currErr
	}
	return dst, nil
}

// PackBiLevelRowSubtractive packs one scanline of a 0x00/0xFF grayscale image into
// MSB-first 1-bit subtractive bytes (bit 1 = black ink, bit 0 = white paper).
// Trailing unused bits in the final byte are always 0 (white / no ink).
// Shared by PWG Raster black_1 (F2 invariant) and PCL 5e 1-bit raster.
func PackBiLevelRowSubtractive(gray *image.Gray, y int, dst []byte) {
	for i := range dst {
		dst[i] = 0
	}
	w := gray.Bounds().Dx()
	sRow := gray.Pix[y*gray.Stride:]
	for x := 0; x < w; x++ {
		if sRow[x] < 128 {
			// Subtractive polarity: black ink = bit 1 (MSB first).
			dst[x>>3] |= 0x80 >> uint(x&7)
		}
	}
}
