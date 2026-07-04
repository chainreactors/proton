package main

import (
	"encoding/json"
	"regexp"
	"sync"
	"unsafe"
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
	rules   []compiledRule
	rulesMu sync.RWMutex
)

// ─── Exported functions ───

//export proton_alloc
func proton_alloc(size uint32) *byte {
	buf := make([]byte, size)
	return &buf[0]
}

//export proton_load_rules
func proton_load_rules(ptr *byte, length uint32) int32 {
	data := unsafe.Slice(ptr, length)

	var ruleSet HaERuleSet
	if err := json.Unmarshal(data, &ruleSet); err != nil {
		return 0
	}

	var compiled []compiledRule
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
			compiled = append(compiled, cr)
		}
	}

	rulesMu.Lock()
	rules = compiled
	rulesMu.Unlock()
	return int32(len(compiled))
}

//export proton_match
func proton_match(ptr *byte, length uint32, outLen *uint32) *byte {
	content := string(unsafe.Slice(ptr, length))

	rulesMu.RLock()
	currentRules := rules
	rulesMu.RUnlock()

	var results []MatchResult
	for _, r := range currentRules {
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

	var out []byte
	if results == nil {
		out = []byte("[]")
	} else {
		out, _ = json.Marshal(results)
	}
	*outLen = uint32(len(out))
	return &out[0]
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

func main() {}
