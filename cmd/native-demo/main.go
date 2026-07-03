package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"regexp"
	"sync"
	"unsafe"

	"github.com/chainreactors/neutron/operators"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/proton/proton/file"
)

// ─── HaE rule model ───

type HaERule struct {
	Name      string `json:"name"`
	Loaded    bool   `json:"loaded"`
	FRegex    string `json:"f_regex"`
	SRegex    string `json:"s_regex"`
	Format    string `json:"format"`
	Color     string `json:"color"`
	Scope     string `json:"scope"`
	Sensitive bool   `json:"sensitive"`
}

type HaEGroup struct {
	Group string    `json:"group"`
	Rules []HaERule `json:"rule"`
}

type HaERuleSet struct {
	Rules []HaEGroup `json:"rules"`
}

// ─── Two engines: raw regexp (same as Java) vs proton Scanner ───

// rawEngine: per-rule regexp, no prefilter — equivalent to HaE Java
type compiledRule struct {
	name   string
	color  string
	first  *regexp.Regexp
	second *regexp.Regexp
	group  int
}

var (
	rawRules []compiledRule
	rawMu    sync.RWMutex

	protonScanner *file.Scanner
	protonMeta    []ruleMeta // template index → name/color
	protonMu      sync.RWMutex
)

type ruleMeta struct {
	Name  string
	Color string
}

type MatchResult struct {
	Name  string   `json:"name"`
	Color string   `json:"color"`
	Data  []string `json:"data"`
	Count int      `json:"count"`
}

// ═══════════ Load rules into both engines ═══════════

//export ProtonLoadRules
func ProtonLoadRules(data *C.char, length C.int) C.int {
	goData := C.GoBytes(unsafe.Pointer(data), length)

	var ruleSet HaERuleSet
	if err := json.Unmarshal(goData, &ruleSet); err != nil {
		return 0
	}

	// Build raw engine (per-rule regexp)
	var raw []compiledRule
	for _, g := range ruleSet.Rules {
		for _, r := range g.Rules {
			if !r.Loaded {
				continue
			}
			cr := compiledRule{
				name:  r.Name,
				color: r.Color,
				group: parseFormatGroup(r.Format),
			}
			pattern := r.FRegex
			if !r.Sensitive {
				pattern = "(?i)" + pattern
			}
			re, err := regexp.Compile(pattern)
			if err != nil {
				continue
			}
			cr.first = re
			if r.SRegex != "" {
				sp := r.SRegex
				if !r.Sensitive {
					sp = "(?i)" + sp
				}
				if sre, err := regexp.Compile(sp); err == nil {
					cr.second = sre
				}
			}
			raw = append(raw, cr)
		}
	}

	// Build proton Scanner (AC prefilter + pattern index)
	var protonRules []file.Rule
	var meta []ruleMeta
	for _, g := range ruleSet.Rules {
		for _, r := range g.Rules {
			if !r.Loaded {
				continue
			}
			pattern := r.FRegex
			if !r.Sensitive {
				pattern = "(?i)" + pattern
			}

			req := &file.Request{}
			req.Extensions = []string{"all"}
			req.Extractors = []*operators.Extractor{{
				Type:       "regex",
				Regex:      []string{pattern},
				RegexGroup: parseFormatGroup(r.Format),
			}}

			protonRules = append(protonRules, file.Rule{
				ID:       slugify(g.Group + "-" + r.Name),
				Name:     r.Name,
				Severity: colorToSeverity(r.Color),
				Requests: []*file.Request{req},
			})
			meta = append(meta, ruleMeta{Name: r.Name, Color: r.Color})
		}
	}

	execOpts := &protocols.ExecuterOptions{Options: &protocols.Options{}}
	for _, rule := range protonRules {
		for _, req := range rule.Requests {
			req.Compile(execOpts)
		}
	}
	scanner := file.NewScanner(protonRules, execOpts)

	rawMu.Lock()
	rawRules = raw
	rawMu.Unlock()

	protonMu.Lock()
	protonScanner = scanner
	protonMeta = meta
	protonMu.Unlock()

	return C.int(len(raw))
}

// ═══════════ Match: raw per-rule regexp ═══════════

//export ProtonMatchRaw
func ProtonMatchRaw(data *C.char, length C.int) *C.char {
	content := C.GoStringN(data, length)
	rawMu.RLock()
	rules := rawRules
	rawMu.RUnlock()

	var results []MatchResult
	for _, r := range rules {
		matches := r.first.FindAllStringSubmatch(content, -1)
		if len(matches) == 0 {
			continue
		}
		seen := make(map[string]struct{})
		var vals []string
		for _, m := range matches {
			var val string
			if r.group > 0 && r.group < len(m) {
				val = m[r.group]
			} else if len(m) > 1 {
				val = m[1]
			} else {
				val = m[0]
			}
			if val == "" {
				continue
			}
			if r.second != nil && !r.second.MatchString(val) {
				continue
			}
			if _, ok := seen[val]; !ok {
				seen[val] = struct{}{}
				vals = append(vals, val)
			}
		}
		if len(vals) > 0 {
			results = append(results, MatchResult{Name: r.name, Color: r.color, Data: vals, Count: len(vals)})
		}
	}
	return marshalResult(results)
}

// ═══════════ Match: proton Scanner (AC prefilter) ═══════════

//export ProtonMatchScanner
func ProtonMatchScanner(data *C.char, length C.int) *C.char {
	goData := C.GoBytes(unsafe.Pointer(data), length)

	protonMu.RLock()
	s := protonScanner
	meta := protonMeta
	protonMu.RUnlock()

	if s == nil {
		return C.CString("[]")
	}

	var results []MatchResult
	for _, group := range s.Groups {
		findings := s.ScanData(goData, "http", group)
		for _, f := range findings {
			// Map finding back to rule metadata
			var m ruleMeta
			for i, rm := range meta {
				if protonScanner != nil && i < len(meta) {
					if f.TemplateName == rm.Name {
						m = rm
						break
					}
				}
			}
			if m.Name == "" {
				m = ruleMeta{Name: f.TemplateName, Color: "gray"}
			}

			var vals []string
			for _, ev := range f.Events {
				vals = append(vals, ev.Value)
			}
			if len(vals) > 0 {
				results = append(results, MatchResult{Name: m.Name, Color: m.Color, Data: vals, Count: len(vals)})
			}
		}
	}
	return marshalResult(results)
}

//export ProtonFreeString
func ProtonFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func marshalResult(results []MatchResult) *C.char {
	if results == nil {
		return C.CString("[]")
	}
	out, _ := json.Marshal(results)
	return C.CString(string(out))
}

func parseFormatGroup(format string) int {
	if format == "" || format == "{0}" {
		return 1
	}
	if len(format) == 3 && format[0] == '{' && format[2] == '}' {
		return int(format[1]-'0') + 1
	}
	return 1
}

func slugify(s string) string {
	out := make([]byte, 0, len(s))
	for _, c := range []byte(s) {
		if c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' {
			out = append(out, c)
		} else if c >= 'A' && c <= 'Z' {
			out = append(out, c+32)
		} else {
			out = append(out, '-')
		}
	}
	return string(out)
}

func colorToSeverity(color string) string {
	switch color {
	case "red":
		return "critical"
	case "orange":
		return "high"
	case "yellow":
		return "medium"
	case "green":
		return "low"
	default:
		return "info"
	}
}

func main() {}
