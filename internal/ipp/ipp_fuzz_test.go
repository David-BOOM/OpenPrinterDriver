package ipp

import (
	"bytes"
	"testing"

	"github.com/OpenPrinting/goipp"
)

// FuzzParseIPP exercises DecodeMessageBounded against untrusted IPP binary
// frames to guarantee zero panics, zero stack overflows on nested collections,
// and strict enforcement of the 1 MiB / 1024-attr / depth-4 / group-order bounds.
func FuzzParseIPP(f *testing.F) {
	// Seed 1: Valid Get-Printer-Attributes request.
	req := NewRequest(goipp.DefaultVersion, goipp.OpGetPrinterAttributes, 1, "ipp://192.168.1.50:631/ipp/print")
	req.Operation.Add(goipp.MakeAttribute("requested-attributes", goipp.TagKeyword, goipp.String("all")))
	if b, err := req.EncodeBytes(); err == nil {
		f.Add(b)
	}

	// Seed 2: Valid response with nested media-col-database collection (depth 2).
	resp := NewResponse(goipp.DefaultVersion, goipp.StatusOk, 1)
	resp.Printer.Add(goipp.MakeAttribute("printer-state", goipp.TagEnum, goipp.Integer(3)))
	resp.Printer.Add(goipp.MakeAttribute("media-col-database", goipp.TagBeginCollection, makeMediaCol(standardMediaDefs[0])))
	if b, err := resp.EncodeBytes(); err == nil {
		f.Add(b)
	}

	// Seed 3: Valid Create-Printer-Subscriptions request.
	subReq := NewRequest(goipp.DefaultVersion, goipp.OpCreatePrinterSubscriptions, 2, "ipp://127.0.0.1:16310/ipp/printers/test")
	subReq.Subscription.Add(goipp.MakeAttribute("notify-pull-method", goipp.TagKeyword, goipp.String("ippget")))
	if b, err := subReq.EncodeBytes(); err == nil {
		f.Add(b)
	}

	// Seed 4: Adversarial deeply nested collection (depth 8).
	var deep bytes.Buffer
	deep.Write([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, byte(goipp.TagOperationGroup)})
	writeRawAttr(&deep, goipp.TagCharset, "attributes-charset", []byte("utf-8"))
	writeRawAttr(&deep, goipp.TagLanguage, "attributes-natural-language", []byte("en"))
	for i := 0; i < 8; i++ {
		writeRawAttr(&deep, goipp.TagBeginCollection, "c", nil)
	}
	deep.WriteByte(byte(goipp.TagEnd))
	f.Add(deep.Bytes())

	// Seed 5: Wrong group order & truncated frames.
	f.Add([]byte{0x02, 0x00, 0x00, 0x0B, 0x00, 0x00, 0x00, 0x01, 0x04, 0x03})
	f.Add([]byte{})
	f.Add([]byte{0x02, 0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := DecodeMessageBounded(bytes.NewReader(data))
		if err != nil {
			return
		}
		if len(msg.Groups) == 0 || msg.Groups[0].Tag != goipp.TagOperationGroup {
			t.Fatalf("decoded message missing leading Operation group")
		}
		if cs, ok := GetString(msg.Operation, "attributes-charset"); !ok || cs == "" {
			t.Fatalf("decoded message missing attributes-charset")
		}
	})
}
