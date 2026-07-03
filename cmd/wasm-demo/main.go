// WASM demo with proton Scanner (AC prefilter).
// Build: GOOS=wasip1 GOARCH=wasm go build -ldflags="-s -w" -o proton-demo.wasm ./cmd/wasm-demo/

package main

import (
	"encoding/json"
	"regexp"
	"sync"
	"unsafe"

	"github.com/chainreactors/neutron/operators"
	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/proton/proton/file"
)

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

type compiledRule struct {
	name   string
	color  string
	first  *regexp.Regexp
	second *regexp.Regexp
	group  int
}

type MatchResult struct {
	Name  string   `json:"name"`
	Color string   `json:"color"`
	Data  []string `json:"data"`
	Count int      `json:"count"`
}

var (
	rawRules []compiledRule
	rawMu    sync.RWMutex

	protonScanner *file.Scanner
	protonMeta    []ruleMeta
	protonMu      sync.RWMutex

	lastResult []byte
)

type ruleMeta struct {
	Name  string
	Color string
}

// ─── Memory interop ───

//go:wasmexport alloc
func alloc(size uint32) uint32 {
	buf := make([]byte, size)
	return uint32(uintptr(unsafe.Pointer(&buf[0])))
}

//go:wasmexport free
func wasmFree(ptr uint32, size uint32) {}

//go:wasmexport result_len
func resultLen() uint32 { return uint32(len(lastResult)) }

//go:wasmexport get_result
func getResult() uint32 {
	if len(lastResult) == 0 {
		return 0
	}
	return uint32(uintptr(unsafe.Pointer(&lastResult[0])))
}

func ptrToBytes(ptr uint32, length uint32) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(uintptr(ptr))), int(length))
}

// ─── Load rules ───

//go:wasmexport load_rules
func loadRules(ptr uint32, length uint32) uint32 {
	data := ptrToBytes(ptr, length)

	var ruleSet HaERuleSet
	if err := json.Unmarshal(data, &ruleSet); err != nil {
		lastResult = []byte(`{"error":"` + err.Error() + `"}`)
		return 0
	}

	// Raw engine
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
			raw = append(raw, cr)
		}
	}

	// Proton Scanner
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
				Severity: "info",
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

	lastResult = []byte(`{"status":"ok","count":` + itoa(len(raw)) + `}`)
	return 1
}

// ─── Match: raw per-rule regexp ───

//go:wasmexport match_raw
func matchRaw(ptr uint32, length uint32) uint32 {
	content := string(ptrToBytes(ptr, length))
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
			if _, ok := seen[val]; !ok {
				seen[val] = struct{}{}
				vals = append(vals, val)
			}
		}
		if len(vals) > 0 {
			results = append(results, MatchResult{Name: r.name, Color: r.color, Data: vals, Count: len(vals)})
		}
	}
	return marshalAndReturn(results)
}

// ─── Match: proton Scanner (AC prefilter) ───

//go:wasmexport match_scanner
func matchScanner(ptr uint32, length uint32) uint32 {
	goData := ptrToBytes(ptr, length)

	protonMu.RLock()
	s := protonScanner
	meta := protonMeta
	protonMu.RUnlock()

	if s == nil {
		lastResult = []byte("[]")
		return uint32(uintptr(unsafe.Pointer(&lastResult[0])))
	}

	var results []MatchResult
	for _, group := range s.Groups {
		findings := s.ScanData(goData, "http", group)
		for _, f := range findings {
			var m ruleMeta
			for _, rm := range meta {
				if f.TemplateName == rm.Name {
					m = rm
					break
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
	return marshalAndReturn(results)
}

func marshalAndReturn(results []MatchResult) uint32 {
	if results == nil {
		lastResult = []byte("[]")
	} else {
		lastResult, _ = json.Marshal(results)
	}
	return uint32(uintptr(unsafe.Pointer(&lastResult[0])))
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

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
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

func main() {}
