package ipp

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"

	"github.com/David-BOOM/OpenPrinterDriver/internal/identity"
	"github.com/David-BOOM/OpenPrinterDriver/internal/security"
	"github.com/OpenPrinting/goipp"
)

// Hard protocol decoding bounds enforced on every untrusted IPP message.
const (
	MaxIPPHeaderBytes     = 1 << 20   // 1 MiB max IPP binary header size
	MaxIPPAttributes      = 1024      // Max named + member attributes per message
	MaxIPPValueEntries    = 4096      // Max total value records (defends against unnamed-value arrays)
	MaxIPPCollectionDepth = 4         // Max nested TagBeginCollection depth
	MaxIPPDocumentBytes   = 256 << 20 // 256 MiB max spooled document body
	maxSanitizedTextLen   = 1024
)

// Sentinel errors returned by the bounded IPP codec.
var (
	ErrIPPHeaderTooLarge  = errors.New("ipp: message header exceeds 1 MiB limit")
	ErrTooManyAttributes  = errors.New("ipp: message exceeds 1024 attribute limit")
	ErrCollectionTooDeep  = errors.New("ipp: collection nesting depth exceeds 4")
	ErrMalformedIPP       = errors.New("ipp: malformed binary message")
	ErrInvalidGroupOrder  = errors.New("ipp: invalid RFC 8010 attribute group order")
	ErrMissingRequiredAttr = errors.New("ipp: missing required operation attribute")
)

// DecodeMessageBounded reads and validates a single IPP binary message from r
// strictly up to TagEnd (0x03) without over-reading trailing document payload bytes.
//
// Enforces:
//   - Hard 1 MiB cap on IPP header bytes
//   - Max 1024 attributes (and 4096 value entries)
//   - Max collection nesting depth 4 (checked before goipp recursion!)
//   - RFC 8010 group ordering (TagOperationGroup first)
//   - Mandatory attributes-charset and attributes-natural-language presence
//   - Control/bidi stripping on all decoded string values via security.StripControlAndBidi
func DecodeMessageBounded(r io.Reader) (*goipp.Message, error) {
	raw, err := scanBoundedIPPFrame(r)
	if err != nil {
		return nil, err
	}

	var msg goipp.Message
	if err := msg.DecodeBytesEx(raw, goipp.DecoderOptions{EnableWorkarounds: true}); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedIPP, err)
	}

	if err := validateOperationAttrs(&msg); err != nil {
		return nil, err
	}

	sanitizeMessage(&msg)
	return &msg, nil
}

// scanBoundedIPPFrame reads exactly one IPP frame (header + attribute groups + TagEnd)
// from r while enforcing byte, attribute-count, collection-depth, and group-order limits.
// It uses unbuffered reads of exact wire field lengths so any trailing document payload
// in r (for Print-Job / Send-Document) remains completely untouched.
func scanBoundedIPPFrame(r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	buf.Grow(512)

	var scratch [256]byte
	readIntoBuf := func(n int) ([]byte, error) {
		if n < 0 || buf.Len()+n > MaxIPPHeaderBytes {
			return nil, ErrIPPHeaderTooLarge
		}
		start := buf.Len()
		if n <= len(scratch) {
			if _, err := io.ReadFull(r, scratch[:n]); err != nil {
				return nil, fmt.Errorf("%w: truncated frame: %v", ErrMalformedIPP, err)
			}
			buf.Write(scratch[:n])
		} else {
			tmp := make([]byte, n)
			if _, err := io.ReadFull(r, tmp); err != nil {
				return nil, fmt.Errorf("%w: truncated frame: %v", ErrMalformedIPP, err)
			}
			buf.Write(tmp)
		}
		return buf.Bytes()[start : start+n], nil
	}

	// 8-byte IPP fixed header: version(2), code(2), request-id(4).
	hdr, err := readIntoBuf(8)
	if err != nil {
		return nil, err
	}
	major := hdr[0]
	if major == 0 {
		return nil, fmt.Errorf("%w: invalid IPP major version 0", ErrMalformedIPP)
	}

	var (
		seenGroup       bool
		collectionDepth int
		attrCount       int
		valueCount      int
	)

	for {
		tb, err := readIntoBuf(1)
		if err != nil {
			return nil, err
		}
		tag := goipp.Tag(tb[0])

		if tag == goipp.TagEnd {
			if collectionDepth != 0 {
				return nil, fmt.Errorf("%w: unclosed collection at TagEnd", ErrMalformedIPP)
			}
			if !seenGroup {
				return nil, fmt.Errorf("%w: message has no attribute groups", ErrInvalidGroupOrder)
			}
			return buf.Bytes(), nil
		}

		if tag == goipp.TagZero {
			return nil, fmt.Errorf("%w: unexpected TagZero", ErrMalformedIPP)
		}

		if tag.IsGroup() {
			if collectionDepth != 0 {
				return nil, fmt.Errorf("%w: group delimiter %s inside collection", ErrMalformedIPP, tag)
			}
			if !seenGroup {
				if tag != goipp.TagOperationGroup {
					return nil, fmt.Errorf("%w: first group must be Operation (0x01), got %s", ErrInvalidGroupOrder, tag)
				}
				seenGroup = true
			}
			continue
		}

		if !seenGroup {
			return nil, fmt.Errorf("%w: attribute value tag %s before Operation group", ErrInvalidGroupOrder, tag)
		}

		// Attribute wire layout: nameLen(2) + name + valLen(2) + value.
		nlBytes, err := readIntoBuf(2)
		if err != nil {
			return nil, err
		}
		nameLen := int(binary.BigEndian.Uint16(nlBytes))
		if nameLen > 0 {
			if _, err := readIntoBuf(nameLen); err != nil {
				return nil, err
			}
		}

		vlBytes, err := readIntoBuf(2)
		if err != nil {
			return nil, err
		}
		valLen := int(binary.BigEndian.Uint16(vlBytes))
		if valLen > 0 {
			if _, err := readIntoBuf(valLen); err != nil {
				return nil, err
			}
		}

		valueCount++
		if valueCount > MaxIPPValueEntries {
			return nil, ErrTooManyAttributes
		}
		if nameLen > 0 || tag == goipp.TagMemberName {
			attrCount++
			if attrCount > MaxIPPAttributes {
				return nil, ErrTooManyAttributes
			}
		}

		switch tag {
		case goipp.TagBeginCollection:
			collectionDepth++
			if collectionDepth > MaxIPPCollectionDepth {
				return nil, ErrCollectionTooDeep
			}
		case goipp.TagEndCollection:
			if collectionDepth == 0 {
				return nil, fmt.Errorf("%w: unmatched TagEndCollection", ErrMalformedIPP)
			}
			collectionDepth--
		}
	}
}

func validateOperationAttrs(msg *goipp.Message) error {
	if len(msg.Groups) == 0 || msg.Groups[0].Tag != goipp.TagOperationGroup {
		return fmt.Errorf("%w: first group must be Operation", ErrInvalidGroupOrder)
	}
	ops := msg.Groups[0].Attrs
	if len(ops) < 2 {
		return fmt.Errorf("%w: operation group requires attributes-charset and attributes-natural-language", ErrMissingRequiredAttr)
	}
	if ops[0].Name != "attributes-charset" {
		return fmt.Errorf("%w: first operation attribute must be attributes-charset (got %q)", ErrInvalidGroupOrder, ops[0].Name)
	}
	if ops[1].Name != "attributes-natural-language" {
		return fmt.Errorf("%w: second operation attribute must be attributes-natural-language (got %q)", ErrInvalidGroupOrder, ops[1].Name)
	}
	cs, ok := GetString(ops, "attributes-charset")
	if !ok || strings.TrimSpace(cs) == "" {
		return fmt.Errorf("%w: empty attributes-charset", ErrMissingRequiredAttr)
	}
	lang, ok := GetString(ops, "attributes-natural-language")
	if !ok || strings.TrimSpace(lang) == "" {
		return fmt.Errorf("%w: empty attributes-natural-language", ErrMissingRequiredAttr)
	}
	return nil
}

func sanitizeMessage(msg *goipp.Message) {
	for gi := range msg.Groups {
		sanitizeAttrs(msg.Groups[gi].Attrs, 0)
	}
	sanitizeAttrs(msg.Operation, 0)
	sanitizeAttrs(msg.Job, 0)
	sanitizeAttrs(msg.Printer, 0)
	sanitizeAttrs(msg.Unsupported, 0)
	sanitizeAttrs(msg.Subscription, 0)
	sanitizeAttrs(msg.EventNotification, 0)
	sanitizeAttrs(msg.Resource, 0)
	sanitizeAttrs(msg.Document, 0)
	sanitizeAttrs(msg.System, 0)
}

func sanitizeAttrs(attrs goipp.Attributes, depth int) {
	if depth > MaxIPPCollectionDepth+1 {
		return
	}
	for i := range attrs {
		attrs[i].Name = security.StripControlAndBidi(attrs[i].Name, 255)
		for j := range attrs[i].Values {
			switch v := attrs[i].Values[j].V.(type) {
			case goipp.String:
				attrs[i].Values[j].V = goipp.String(security.StripControlAndBidi(string(v), maxSanitizedTextLen))
			case goipp.TextWithLang:
				v.Lang = security.StripControlAndBidi(v.Lang, 64)
				v.Text = security.StripControlAndBidi(v.Text, maxSanitizedTextLen)
				attrs[i].Values[j].V = v
			case goipp.Collection:
				sanitizeAttrs(goipp.Attributes(v), depth+1)
				attrs[i].Values[j].V = v
			}
		}
	}
}

// NewRequest builds an IPP request message with strict RFC 8011 §4.1.4 attribute
// ordering: attributes-charset FIRST, attributes-natural-language SECOND,
// printer-uri THIRD (rewritten to ipp:// or ipps://).
func NewRequest(version goipp.Version, op goipp.Op, reqID uint32, printerURI string) *goipp.Message {
	if version == 0 {
		version = goipp.DefaultVersion
	}
	m := goipp.NewRequest(version, op, reqID)
	m.Operation.Add(goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")))
	m.Operation.Add(goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en")))
	if printerURI != "" {
		m.Operation.Add(goipp.MakeAttribute("printer-uri", goipp.TagURI, goipp.String(ToIPPURI(printerURI))))
	}
	return m
}

// NewResponse builds an IPP response message with required charset and language attributes.
func NewResponse(version goipp.Version, status goipp.Status, reqID uint32) *goipp.Message {
	if version == 0 {
		version = goipp.DefaultVersion
	}
	m := goipp.NewResponse(version, status, reqID)
	m.Operation.Add(goipp.MakeAttribute("attributes-charset", goipp.TagCharset, goipp.String("utf-8")))
	m.Operation.Add(goipp.MakeAttribute("attributes-natural-language", goipp.TagLanguage, goipp.String("en")))
	return m
}

// ToIPPURI rewrites http:// -> ipp:// and https:// -> ipps:// for strict RFC 8011
// printer-uri encoding (Quirk #8 mitigation).
func ToIPPURI(rawURI string) string {
	s := strings.TrimSpace(rawURI)
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "https://"):
		return "ipps://" + s[len("https://"):]
	case strings.HasPrefix(lower, "http://"):
		return "ipp://" + s[len("http://"):]
	default:
		return s
	}
}

// ToHTTPURL converts an IPP/IPPS identity.Endpoint into an HTTP/HTTPS URL and
// matching RFC 8011 ipp:// / ipps:// printer-uri.
func ToHTTPURL(ep identity.Endpoint) (httpURL, ippURI string, err error) {
	host := strings.TrimSpace(ep.Host)
	if host == "" {
		return "", "", fmt.Errorf("%w: empty endpoint host", ErrMalformedIPP)
	}
	port := ep.Port
	if port == 0 {
		port = ep.Transport.DefaultPort()
	}
	if port == 0 {
		return "", "", fmt.Errorf("%w: unsupported IPP transport %q", ErrMalformedIPP, ep.Transport)
	}

	rp := strings.TrimSpace(ep.ResourcePath)
	if rp == "" {
		rp = "ipp/print"
	}
	cleanRP, err := security.ValidateResourcePath(rp)
	if err != nil {
		return "", "", err
	}
	pathPart := "/" + strings.TrimLeft(cleanRP, "/")
	hostPort := net.JoinHostPort(host, strconv.Itoa(int(port)))

	switch ep.Transport {
	case identity.TransportIPPS:
		return "https://" + hostPort + pathPart, "ipps://" + hostPort + pathPart, nil
	case identity.TransportIPP:
		return "http://" + hostPort + pathPart, "ipp://" + hostPort + pathPart, nil
	default:
		return "", "", fmt.Errorf("%w: endpoint transport %q is not IPP/IPPS", ErrMalformedIPP, ep.Transport)
	}
}

// FindAttr locates the first attribute with the given name.
func FindAttr(attrs goipp.Attributes, name string) (goipp.Attribute, bool) {
	for _, a := range attrs {
		if a.Name == name {
			return a, true
		}
	}
	return goipp.Attribute{}, false
}

// GetString extracts the first string-compatible value for name.
func GetString(attrs goipp.Attributes, name string) (string, bool) {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return "", false
	}
	return valueToString(a.Values[0].V)
}

// GetStrings extracts all string-compatible values for name.
func GetStrings(attrs goipp.Attributes, name string) []string {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return nil
	}
	out := make([]string, 0, len(a.Values))
	for _, v := range a.Values {
		if s, ok := valueToString(v.V); ok {
			out = append(out, s)
		}
	}
	return out
}

func valueToString(v goipp.Value) (string, bool) {
	switch x := v.(type) {
	case goipp.String:
		return string(x), true
	case goipp.TextWithLang:
		return x.Text, true
	case goipp.Binary:
		return string(x), true
	default:
		return "", false
	}
}

// GetInt extracts the first integer or enum value for name.
func GetInt(attrs goipp.Attributes, name string) (int, bool) {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return 0, false
	}
	if n, ok := a.Values[0].V.(goipp.Integer); ok {
		return int(n), true
	}
	return 0, false
}

// GetInts extracts all integer or enum values for name.
func GetInts(attrs goipp.Attributes, name string) []int {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return nil
	}
	out := make([]int, 0, len(a.Values))
	for _, v := range a.Values {
		if n, ok := v.V.(goipp.Integer); ok {
			out = append(out, int(n))
		}
	}
	return out
}

// GetBool extracts the first boolean value for name.
func GetBool(attrs goipp.Attributes, name string) (bool, bool) {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return false, false
	}
	if b, ok := a.Values[0].V.(goipp.Boolean); ok {
		return bool(b), true
	}
	return false, false
}

// GetRange extracts an integer range (or single integer as lower==upper) for name.
func GetRange(attrs goipp.Attributes, name string) (lower, upper int, ok bool) {
	a, found := FindAttr(attrs, name)
	if !found || len(a.Values) == 0 {
		return 0, 0, false
	}
	switch v := a.Values[0].V.(type) {
	case goipp.Range:
		return v.Lower, v.Upper, true
	case goipp.Integer:
		return int(v), int(v), true
	default:
		return 0, 0, false
	}
}

// GetResolutionsDPI extracts unique horizontal DPI values from IPP resolution attributes.
func GetResolutionsDPI(attrs goipp.Attributes, name string) []int {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return nil
	}
	seen := make(map[int]bool, len(a.Values))
	var out []int
	for _, v := range a.Values {
		res, ok := v.V.(goipp.Resolution)
		if !ok || res.Xres <= 0 {
			continue
		}
		dpi := res.Xres
		if res.Units == goipp.UnitsDpcm {
			dpi = int(float64(res.Xres)*2.54 + 0.5)
		}
		if dpi > 0 && !seen[dpi] {
			seen[dpi] = true
			out = append(out, dpi)
		}
	}
	return out
}

// GetCollections extracts all collection values for name.
func GetCollections(attrs goipp.Attributes, name string) []goipp.Collection {
	a, ok := FindAttr(attrs, name)
	if !ok || len(a.Values) == 0 {
		return nil
	}
	out := make([]goipp.Collection, 0, len(a.Values))
	for _, v := range a.Values {
		if col, ok := v.V.(goipp.Collection); ok {
			out = append(out, col)
		}
	}
	return out
}
