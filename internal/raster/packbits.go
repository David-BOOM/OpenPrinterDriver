package raster

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
)

// PackBitsMode distinguishes strict PWG 5102.4 PackBits from Apple URF PackBits.
type PackBitsMode int

const (
	// PackBitsPWG implements PWG 5102.4 §4.4 two-level whole-unit PackBits.
	// Control byte 0x80 is NEVER emitted and is rejected on decode.
	PackBitsPWG PackBitsMode = iota
	// PackBitsURF implements Apple UNIRAST two-level whole-unit PackBits.
	// Control byte 0x80 fills the remainder of the current scanline with white (0xFF).
	PackBitsURF
)

// EncodePackBitsLine compresses one uncompressed scanline of length bytesPerLine
// using whole-pixel PackBits in the given mode and appends to dst.
//
// In PackBitsPWG mode, control byte 0x80 is mathematically never emitted:
//   - Repeat run (1..128 identical units): control = count-1 (0x00..0x7F) + 1 unit
//   - Literal run (2..128 distinct units): control = 257-count (0xFF..0x81) + count units
//
// In PackBitsURF mode, trailing runs of 0xFF (white) extending to EOL are encoded
// with the single control byte 0x80.
func EncodePackBitsLine(dst, line []byte, unitBytes int, mode PackBitsMode) ([]byte, error) {
	if unitBytes <= 0 || len(line) == 0 || len(line)%unitBytes != 0 {
		return dst, fmt.Errorf("%w: line length %d not divisible by unit size %d", ErrInvalidPackBits, len(line), unitBytes)
	}
	if len(line) > MaxScanlineBytes {
		return dst, fmt.Errorf("%w: %d bytes", ErrScanlineTooLarge, len(line))
	}

	numUnits := len(line) / unitBytes
	for i := 0; i < numUnits; {
		// URF extension: if all remaining bytes on this scanline are white (0xFF),
		// terminate scanline with a single 0x80 control byte.
		if mode == PackBitsURF && allBytesEqual(line[i*unitBytes:], 0xFF) {
			dst = append(dst, 0x80)
			break
		}

		// Measure identical-unit repeat run starting at i (max 128 units).
		run := 1
		u0 := line[i*unitBytes : (i+1)*unitBytes]
		for run < 128 && i+run < numUnits {
			uNext := line[(i+run)*unitBytes : (i+run+1)*unitBytes]
			if !bytes.Equal(u0, uNext) {
				break
			}
			run++
		}

		if run >= 2 || i == numUnits-1 {
			dst = append(dst, byte(run-1)) // 0x00..0x7F
			dst = append(dst, u0...)
			i += run
			continue
		}

		// Literal run of distinct adjacent units: 2 <= lit <= 128.
		// Control byte = 257 - lit (0xFF down to 0x81; never 0x80).
		lit := 2
		for lit < 128 && i+lit < numUnits {
			// Stop before trailing URF white fill.
			if mode == PackBitsURF && allBytesEqual(line[(i+lit)*unitBytes:], 0xFF) {
				break
			}
			// Stop if a repeat run of >=2 starts at i+lit.
			if i+lit+1 < numUnits {
				a := line[(i+lit)*unitBytes : (i+lit+1)*unitBytes]
				b := line[(i+lit+1)*unitBytes : (i+lit+2)*unitBytes]
				if bytes.Equal(a, b) {
					break
				}
			}
			lit++
		}

		dst = append(dst, byte(257-lit)) // 0x81..0xFF
		dst = append(dst, line[i*unitBytes:(i+lit)*unitBytes]...)
		i += lit
	}
	return dst, nil
}

// EncodePackBitsPage compresses height scanlines (supplied via getRow(y)) using
// two-level PackBits (line-repeat prefix 0..255 + whole-unit PackBits per unique line).
func EncodePackBitsPage(w io.Writer, height, bytesPerLine, unitBytes int, mode PackBitsMode, getRow func(y int, dst []byte)) error {
	return encodePackBitsPageCtx(context.Background(), w, height, bytesPerLine, unitBytes, mode, getRow)
}

func encodePackBitsPageCtx(ctx context.Context, w io.Writer, height, bytesPerLine, unitBytes int, mode PackBitsMode, getRow func(y int, dst []byte)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if height <= 0 || height > MaxPageDim {
		return fmt.Errorf("%w: height %d", ErrInvalidDimensions, height)
	}
	if bytesPerLine <= 0 || bytesPerLine > MaxScanlineBytes {
		return fmt.Errorf("%w: %d bytes", ErrScanlineTooLarge, bytesPerLine)
	}
	if unitBytes <= 0 || bytesPerLine%unitBytes != 0 {
		return fmt.Errorf("%w: bytesPerLine %d not divisible by unitBytes %d", ErrInvalidPackBits, bytesPerLine, unitBytes)
	}

	bw := bufio.NewWriterSize(w, 32*1024)
	prevRow := make([]byte, bytesPerLine)
	currRow := make([]byte, bytesPerLine)
	encoded := make([]byte, 0, bytesPerLine+64)

	flush := func(row []byte, repeatCount int) error {
		encoded = encoded[:0]
		var err error
		encoded, err = EncodePackBitsLine(encoded, row, unitBytes, mode)
		if err != nil {
			return err
		}
		if err := bw.WriteByte(byte(repeatCount - 1)); err != nil {
			return err
		}
		_, err = bw.Write(encoded)
		return err
	}

	getRow(0, prevRow)
	repeatCount := 1

	for y := 1; y < height; y++ {
		if y&63 == 0 {
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		getRow(y, currRow)
		if repeatCount < 256 && bytes.Equal(currRow, prevRow) {
			repeatCount++
			continue
		}
		if err := flush(prevRow, repeatCount); err != nil {
			return err
		}
		prevRow, currRow = currRow, prevRow
		repeatCount = 1
	}

	if err := flush(prevRow, repeatCount); err != nil {
		return err
	}
	return bw.Flush()
}

// DecodePackBitsPage decodes a two-level PackBits compressed page from br,
// enforcing strict scanline, height, and control-byte bounds.
// onRow receives the starting row index y, the repeat count (1..256), and the
// uncompressed scanline slice (valid only for the duration of the call).
func DecodePackBitsPage(br *bufio.Reader, height, bytesPerLine, unitBytes int, mode PackBitsMode, onRow func(y, repeat int, row []byte)) error {
	return decodePackBitsPageCtx(context.Background(), br, height, bytesPerLine, unitBytes, mode, onRow)
}

func decodePackBitsPageCtx(ctx context.Context, br *bufio.Reader, height, bytesPerLine, unitBytes int, mode PackBitsMode, onRow func(y, repeat int, row []byte)) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if height <= 0 || height > MaxPageDim {
		return fmt.Errorf("%w: height %d", ErrInvalidDimensions, height)
	}
	if bytesPerLine <= 0 || bytesPerLine > MaxScanlineBytes {
		return fmt.Errorf("%w: %d bytes", ErrScanlineTooLarge, bytesPerLine)
	}
	if unitBytes <= 0 || bytesPerLine%unitBytes != 0 {
		return fmt.Errorf("%w: bytesPerLine %d not divisible by unitBytes %d", ErrInvalidPackBits, bytesPerLine, unitBytes)
	}
	if int64(height)*int64(bytesPerLine) > MaxTotalDecodedBytes {
		return fmt.Errorf("%w: raw page size %d", ErrTotalBytesExceeded, int64(height)*int64(bytesPerLine))
	}

	lineBuf := make([]byte, bytesPerLine)
	unitBuf := make([]byte, unitBytes)
	rowsSinceCheck := 0

	for y := 0; y < height; {
		if rowsSinceCheck >= 64 {
			if err := ctx.Err(); err != nil {
				return err
			}
			rowsSinceCheck = 0
		}
		repByte, err := br.ReadByte()
		if err != nil {
			return fmt.Errorf("%w: reading line repeat byte at row %d: %v", ErrCorruptStream, y, err)
		}
		repeatLines := int(repByte) + 1
		if y+repeatLines > height {
			return fmt.Errorf("%w: line repeat %d at row %d exceeds page height %d", ErrInvalidPackBits, repeatLines, y, height)
		}

		for pos := 0; pos < bytesPerLine; {
			ctrl, err := br.ReadByte()
			if err != nil {
				return fmt.Errorf("%w: reading PackBits control byte at row %d col %d: %v", ErrCorruptStream, y, pos, err)
			}

			switch {
			case ctrl <= 0x7F:
				// Repeat single unit (ctrl + 1) times (1..128).
				count := int(ctrl) + 1
				total := count * unitBytes
				if pos+total > bytesPerLine {
					return fmt.Errorf("%w: repeat run (%d bytes) overflows scanline (%d) at row %d", ErrInvalidPackBits, total, bytesPerLine, y)
				}
				if _, err := io.ReadFull(br, unitBuf); err != nil {
					return fmt.Errorf("%w: reading repeat unit at row %d: %v", ErrCorruptStream, y, err)
				}
				if unitBytes == 1 {
					v := unitBuf[0]
					end := pos + total
					for k := pos; k < end; k++ {
						lineBuf[k] = v
					}
				} else {
					for k := 0; k < count; k++ {
						copy(lineBuf[pos+k*unitBytes:], unitBuf)
					}
				}
				pos += total

			case ctrl == 0x80:
				if mode == PackBitsPWG {
					return fmt.Errorf("%w: control byte 0x80 forbidden in PWG Raster at row %d", ErrInvalidPackBits, y)
				}
				// URF mode: fill remaining scanline bytes with white (0xFF).
				for k := pos; k < bytesPerLine; k++ {
					lineBuf[k] = 0xFF
				}
				pos = bytesPerLine

			default:
				// Literal run: 257 - ctrl units (2..128).
				count := 257 - int(ctrl)
				total := count * unitBytes
				if pos+total > bytesPerLine {
					return fmt.Errorf("%w: literal run (%d bytes) overflows scanline (%d) at row %d", ErrInvalidPackBits, total, bytesPerLine, y)
				}
				if _, err := io.ReadFull(br, lineBuf[pos:pos+total]); err != nil {
					return fmt.Errorf("%w: reading literal run at row %d: %v", ErrCorruptStream, y, err)
				}
				pos += total
			}
		}

		if onRow != nil {
			onRow(y, repeatLines, lineBuf)
		}
		y += repeatLines
		rowsSinceCheck += repeatLines
	}
	return nil
}

func allBytesEqual(b []byte, v byte) bool {
	for _, x := range b {
		if x != v {
			return false
		}
	}
	return true
}
