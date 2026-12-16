package mockprinter

import (
	"bytes"
	"fmt"
	"image"
	"strings"
	"time"

	"github.com/OpenPrinting/goipp"

	"github.com/David-BOOM/OpenPrinterDriver/internal/raster"
)

// CapturedJob records a print job received by a MockPrinter over any supported
// transport ("ipp", "ipps", "raw9100", or "lpr515"), including raw wire bytes,
// normalized IPP attributes, and auto-decoded raster pages for golden pixel assertions.
type CapturedJob struct {
	JobID          int
	JobName        string
	DocumentFormat string
	IPPAttrs       map[string]any
	RawBytes       []byte
	DecodedPages   []raster.PageCanvas
	DecodeErr      error
	ReceivedAt     time.Time
	Transport      string // "ipp", "ipps", "raw9100", "lpr515"
	ChunkedRequest bool
	HadExpect100   bool

	// Optional transport-specific metadata for legacy RAW 9100 / LPR 515 assertions.
	QueueName   string
	ControlFile string
	PJLCommands []string
}

// Clone returns a defensive copy of CapturedJob so callers can inspect captured
// results concurrently without racing against MockPrinter state updates.
func (j CapturedJob) Clone() CapturedJob {
	out := j
	if j.RawBytes != nil {
		out.RawBytes = append([]byte(nil), j.RawBytes...)
	}
	if j.IPPAttrs != nil {
		out.IPPAttrs = cloneAttrMap(j.IPPAttrs)
	}
	if j.DecodedPages != nil {
		out.DecodedPages = make([]raster.PageCanvas, len(j.DecodedPages))
		for i, p := range j.DecodedPages {
			cp := p
			if p.Image != nil {
				img := image.NewNRGBA(p.Image.Rect)
				copy(img.Pix, p.Image.Pix)
				cp.Image = img
			}
			out.DecodedPages[i] = cp
		}
	}
	if j.PJLCommands != nil {
		out.PJLCommands = append([]string(nil), j.PJLCommands...)
	}
	return out
}

func cloneAttrMap(src map[string]any) map[string]any {
	dst := make(map[string]any, len(src))
	for k, v := range src {
		dst[k] = cloneAttrValue(v)
	}
	return dst
}

func cloneAttrValue(v any) any {
	switch tv := v.(type) {
	case []byte:
		return append([]byte(nil), tv...)
	case []string:
		return append([]string(nil), tv...)
	case []int:
		return append([]int(nil), tv...)
	case []any:
		cp := make([]any, len(tv))
		for i, elem := range tv {
			cp[i] = cloneAttrValue(elem)
		}
		return cp
	case map[string]any:
		return cloneAttrMap(tv)
	default:
		return v
	}
}

// DecodeCapturedPages auto-decodes PWG Raster (image/pwg-raster or "RaS2" magic)
// and Apple Raster / URF (image/urf or "UNIRAST\0" magic) payloads into
// raster.PageCanvas slices for golden pixel assertions. For non-raster formats
// (PDF, PCLm, PCL 5e, plain text), it returns (nil, nil).
func DecodeCapturedPages(format string, raw []byte) ([]raster.PageCanvas, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	norm := strings.ToLower(strings.TrimSpace(format))
	switch {
	case norm == raster.FormatPWGRaster || bytes.HasPrefix(raw, []byte(raster.PWGSyncWord)):
		return raster.DecodePWG(bytes.NewReader(raw))
	case norm == raster.FormatURF || bytes.HasPrefix(raw, []byte(raster.URFMagic)):
		return raster.DecodeURF(bytes.NewReader(raw))
	default:
		return nil, nil
	}
}

// SniffDocumentFormat determines a canonical MIME format from an explicit hint
// or magic byte prefix when a transport (such as RAW 9100 or LPR 515) does not
// carry an explicit MIME type.
func SniffDocumentFormat(hint string, raw []byte) string {
	h := strings.TrimSpace(hint)
	if h != "" && !strings.EqualFold(h, "application/octet-stream") {
		return h
	}
	switch {
	case bytes.HasPrefix(raw, []byte(raster.PWGSyncWord)):
		return raster.FormatPWGRaster
	case bytes.HasPrefix(raw, []byte(raster.URFMagic)):
		return raster.FormatURF
	case bytes.Contains(raw[:min(len(raw), 128)], []byte("%PCLm")):
		return raster.FormatPCLm
	case bytes.HasPrefix(raw, []byte("%PDF-")):
		return raster.FormatPDF
	case bytes.HasPrefix(raw, []byte("\x89PNG\r\n\x1a\n")):
		return raster.FormatPNG
	case bytes.HasPrefix(raw, []byte{0xFF, 0xD8, 0xFF}):
		return raster.FormatJPEG
	case bytes.Contains(raw[:min(len(raw), 512)], []byte("@PJL")) ||
		bytes.HasPrefix(raw, []byte("\x1b%-12345X")) ||
		bytes.HasPrefix(raw, []byte("\x1bE")):
		return raster.FormatPCL5e
	case h != "":
		return h
	default:
		return "application/octet-stream"
	}
}

// ExtractPJLCommands parses leading/trailing "@PJL ..." command lines from a
// RAW 9100 / PCL payload for job-wrapper assertions.
func ExtractPJLCommands(raw []byte) []string {
	if !bytes.Contains(raw, []byte("@PJL")) {
		return nil
	}
	var cmds []string
	// Scan line-by-line only through ASCII header/trailer sections.
	pos := 0
	for pos < len(raw) {
		idx := bytes.Index(raw[pos:], []byte("@PJL"))
		if idx < 0 {
			break
		}
		start := pos + idx
		end := start
		for end < len(raw) && raw[end] != '\n' && raw[end] != '\r' && raw[end] != 0x1b && end-start < 512 {
			end++
		}
		line := strings.TrimSpace(string(raw[start:end]))
		if line != "" {
			cmds = append(cmds, line)
		}
		pos = end
		if pos < len(raw) {
			pos++
		}
	}
	return cmds
}

// extractPJLJobName extracts NAME="..." from an @PJL JOB header if present.
func extractPJLJobName(cmds []string) string {
	for _, c := range cmds {
		upper := strings.ToUpper(c)
		if !strings.HasPrefix(upper, "@PJL JOB") {
			continue
		}
		idx := strings.Index(upper, "NAME=")
		if idx < 0 {
			continue
		}
		val := strings.TrimSpace(c[idx+5:])
		if len(val) >= 2 && val[0] == '"' {
			if end := strings.IndexByte(val[1:], '"'); end >= 0 {
				return val[1 : 1+end]
			}
		}
		if sp := strings.IndexAny(val, " \t"); sp >= 0 {
			return val[:sp]
		}
		return val
	}
	return ""
}

// extractIPPAttrs converts Operation, Job, and Document attribute groups from
// a goipp.Message into a plain map[string]any suitable for test assertions.
func extractIPPAttrs(msg *goipp.Message) map[string]any {
	out := make(map[string]any)
	if msg == nil {
		return out
	}
	addGroup := func(attrs goipp.Attributes) {
		for _, attr := range attrs {
			if attr.Name == "" {
				continue
			}
			out[attr.Name] = goippValuesToAny(attr.Values)
		}
	}
	addGroup(msg.Operation)
	addGroup(msg.Job)
	addGroup(msg.Document)
	return out
}

func mergeAttrMaps(base, extra map[string]any) map[string]any {
	out := make(map[string]any, len(base)+len(extra))
	for k, v := range base {
		out[k] = cloneAttrValue(v)
	}
	for k, v := range extra {
		out[k] = cloneAttrValue(v)
	}
	return out
}

func goippValuesToAny(vals goipp.Values) any {
	if len(vals) == 0 {
		return nil
	}
	if len(vals) == 1 {
		return goippValueToAny(vals[0].V)
	}

	raw := make([]any, len(vals))
	allStr := true
	allInt := true
	for i, item := range vals {
		v := goippValueToAny(item.V)
		raw[i] = v
		if _, ok := v.(string); !ok {
			allStr = false
		}
		if _, ok := v.(int); !ok {
			allInt = false
		}
	}
	if allStr {
		ss := make([]string, len(raw))
		for i, v := range raw {
			ss[i] = v.(string)
		}
		return ss
	}
	if allInt {
		ii := make([]int, len(raw))
		for i, v := range raw {
			ii[i] = v.(int)
		}
		return ii
	}
	return raw
}

func goippValueToAny(v goipp.Value) any {
	switch tv := v.(type) {
	case goipp.Integer:
		return int(tv)
	case goipp.Boolean:
		return bool(tv)
	case goipp.String:
		return string(tv)
	case goipp.TextWithLang:
		return tv.Text
	case goipp.Binary:
		return append([]byte(nil), []byte(tv)...)
	case goipp.Range:
		return [2]int{tv.Lower, tv.Upper}
	case goipp.Resolution:
		return fmt.Sprintf("%dx%ddpi", tv.Xres, tv.Yres)
	case goipp.Collection:
		m := make(map[string]any, len(tv))
		for _, attr := range tv {
			m[attr.Name] = goippValuesToAny(attr.Values)
		}
		return m
	case goipp.Time:
		return tv.Time
	case goipp.Void:
		return nil
	default:
		if v == nil {
			return nil
		}
		return v.String()
	}
}
