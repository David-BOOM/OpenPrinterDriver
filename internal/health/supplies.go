package health

import (
	"fmt"
	"strings"

	"github.com/David-BOOM/OpenPrinterDriver/internal/discovery"
	"github.com/David-BOOM/OpenPrinterDriver/internal/ipp"
)

// RFC 3805 / PWG 5100.13 special negative marker supply level codes.
const (
	SupplyLevelNA      = -1 // Not applicable / not supported for this supply
	SupplyLevelUnknown = -2 // Level could not be determined
	SupplyLevelOK      = -3 // Some remaining (OK, exact percentage unavailable)

	defaultLowThreshold = 15
)

// SupplyLevel represents a normalized ink, toner, or maintenance supply level.
// Level is in 0..100 or one of the standard negative codes (-1 N/A, -2 Unknown, -3 OK).
// Status is one of "ok", "low", "empty", "unknown", or "na".
type SupplyLevel struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	ColorHex string `json:"color_hex"`
	Level    int    `json:"level"`
	Status   string `json:"status"`
}

// NormalizeSupplies normalizes printer supplies from IPP (CUPS marker-* / PWG 5100.13
// printer-supply) with automatic fallback to SNMP Printer-MIB supplies when IPP
// supplies are absent. Standard negative codes (-1 N/A, -2 Unknown, -3 OK) are
// preserved faithfully without clamping to 0%.
func NormalizeSupplies(ippSupplies []ipp.SupplyInfo, snmpSupplies []discovery.SNMPSupply) []SupplyLevel {
	if len(ippSupplies) > 0 {
		out := make([]SupplyLevel, 0, len(ippSupplies))
		for i, s := range ippSupplies {
			name := strings.TrimSpace(s.Name)
			if name == "" {
				name = fmt.Sprintf("Supply %d", i+1)
			}
			level, status := normalizeLevelAndStatus(s.Level, s.LowLevel, s.HighLevel)
			out = append(out, SupplyLevel{
				Name:     name,
				Type:     normalizeSupplyType(s.Type, name),
				ColorHex: InferSupplyColorHex(name, s.Color),
				Level:    level,
				Status:   status,
			})
		}
		return out
	}

	if len(snmpSupplies) > 0 {
		out := make([]SupplyLevel, 0, len(snmpSupplies))
		for i, s := range snmpSupplies {
			name := strings.TrimSpace(s.Description)
			if name == "" {
				if s.Index > 0 {
					name = fmt.Sprintf("Supply %d", s.Index)
				} else {
					name = fmt.Sprintf("Supply %d", i+1)
				}
			}
			level, status := normalizeLevelAndStatus(s.Level, defaultLowThreshold, s.MaxCapacity)
			out = append(out, SupplyLevel{
				Name:     name,
				Type:     normalizeSupplyType("", name),
				ColorHex: InferSupplyColorHex(name, ""),
				Level:    level,
				Status:   status,
			})
		}
		return out
	}

	return nil
}

func normalizeLevelAndStatus(rawLevel, rawLow, rawMax int) (int, string) {
	switch rawLevel {
	case SupplyLevelNA:
		return SupplyLevelNA, "na"
	case SupplyLevelUnknown:
		return SupplyLevelUnknown, "unknown"
	case SupplyLevelOK:
		return SupplyLevelOK, "ok"
	}
	if rawLevel < SupplyLevelOK {
		return SupplyLevelUnknown, "unknown"
	}

	pct := rawLevel
	lowPct := defaultLowThreshold

	if rawMax > 0 {
		if rawMax != 100 {
			pct = (rawLevel * 100) / rawMax
		}
		if rawLow > 0 {
			if rawMax != 100 {
				lowPct = (rawLow * 100) / rawMax
			} else {
				lowPct = rawLow
			}
		}
	} else {
		// Unknown or N/A max capacity: treat 0..100 as percentage; >100 as "some remaining" OK.
		if rawLevel > 100 {
			return SupplyLevelOK, "ok"
		}
		if rawLow > 0 && rawLow <= 100 {
			lowPct = rawLow
		}
	}

	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	if lowPct <= 0 || lowPct >= 100 {
		lowPct = defaultLowThreshold
	}

	switch {
	case pct == 0:
		return 0, "empty"
	case pct <= lowPct:
		return pct, "low"
	default:
		return pct, "ok"
	}
}

func normalizeSupplyType(rawType, name string) string {
	t := strings.ToLower(strings.TrimSpace(rawType))
	if t != "" && t != "unknown" && t != "other" {
		return t
	}
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "waste"):
		if strings.Contains(lower, "toner") {
			return "waste-toner"
		}
		return "waste-ink"
	case strings.Contains(lower, "toner"):
		return "toner"
	case strings.Contains(lower, "ink"):
		return "ink"
	case strings.Contains(lower, "drum") || strings.Contains(lower, "opc"):
		return "opc"
	case strings.Contains(lower, "fuser"):
		return "fuser"
	default:
		if t != "" {
			return t
		}
		return "supply"
	}
}

// InferSupplyColorHex returns a normalized #RRGGBB hex color for a marker supply,
// preferring a valid explicit hex code and falling back to name-based color matching
// for Black, Cyan, Magenta, Yellow, Tri-color, Gray, and common photo inks.
func InferSupplyColorHex(name, rawColor string) string {
	if hex, ok := parseHexColor(rawColor); ok {
		return hex
	}
	if hex, ok := matchColorWords(rawColor); ok {
		return hex
	}
	if hex, ok := matchColorWords(name); ok {
		return hex
	}
	return "#6B7280"
}

func parseHexColor(s string) (string, bool) {
	c := strings.TrimSpace(s)
	if !strings.HasPrefix(c, "#") {
		return "", false
	}
	hexPart := c[1:]
	if len(hexPart) == 3 {
		for i := 0; i < 3; i++ {
			if !isHexByte(hexPart[i]) {
				return "", false
			}
		}
		expanded := []byte{
			'#',
			hexPart[0], hexPart[0],
			hexPart[1], hexPart[1],
			hexPart[2], hexPart[2],
		}
		return strings.ToUpper(string(expanded)), true
	}
	if len(hexPart) == 6 {
		for i := 0; i < 6; i++ {
			if !isHexByte(hexPart[i]) {
				return "", false
			}
		}
		return "#" + strings.ToUpper(hexPart), true
	}
	return "", false
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func matchColorWords(s string) (string, bool) {
	lower := strings.ToLower(strings.TrimSpace(s))
	if lower == "" || lower == "none" {
		return "", false
	}

	switch {
	case strings.Contains(lower, "tri-color") || strings.Contains(lower, "tricolor") || strings.Contains(lower, "tri color") || strings.Contains(lower, "cmy"):
		return "#6366F1", true
	case strings.Contains(lower, "light cyan") || strings.Contains(lower, "photo cyan"):
		return "#66E0FF", true
	case strings.Contains(lower, "light magenta") || strings.Contains(lower, "photo magenta"):
		return "#FF80FF", true
	case strings.Contains(lower, "cyan"):
		return "#00FFFF", true
	case strings.Contains(lower, "magenta"):
		return "#FF00FF", true
	case strings.Contains(lower, "yellow"):
		return "#FFFF00", true
	case strings.Contains(lower, "photo black") || strings.Contains(lower, "matte black") || strings.Contains(lower, "black"):
		return "#000000", true
	case strings.Contains(lower, "gray") || strings.Contains(lower, "grey"):
		return "#808080", true
	case strings.Contains(lower, "red"):
		return "#EF4444", true
	case strings.Contains(lower, "green"):
		return "#22C55E", true
	case strings.Contains(lower, "blue"):
		return "#3B82F6", true
	case strings.Contains(lower, "orange"):
		return "#F97316", true
	case strings.Contains(lower, "color") || strings.Contains(lower, "colour"):
		return "#6366F1", true
	case strings.Contains(lower, "waste"):
		return "#6B7280", true
	default:
		return "", false
	}
}
