package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/chainreactors/neutron/protocols"
	"github.com/chainreactors/proton/proton/file"
	"github.com/chainreactors/proton/template"
	"gopkg.in/yaml.v3"
)

const version = "v0.3.0"

// FindAll flag constants (bitmask).
const (
	FlagFullMatch      = 1
	FlagSkipValidation = 2
	FlagBlockScan      = 4
)

var (
	scanners   = make(map[int]*file.Scanner)
	scannersMu sync.RWMutex
	nextHandle int64
)

//export ProtonVersion
func ProtonVersion() *C.char {
	return C.CString(version)
}

// ProtonNewScanner creates a scanner from template YAML files on disk.
// path can be a single YAML file or a directory.
// Returns handle > 0 on success, 0 on error.
//
//export ProtonNewScanner
func ProtonNewScanner(path *C.char) C.int {
	if path == nil {
		return 0
	}
	goPath := C.GoString(path)

	execOpts := &protocols.ExecuterOptions{Options: &protocols.Options{}}
	tmpls, err := loadFromPath(goPath, execOpts)
	if err != nil || len(tmpls) == 0 {
		return 0
	}

	return C.int(registerScanner(tmpls, execOpts))
}

// ProtonLoadTemplate creates a scanner from in-memory YAML template(s).
// data is YAML content (single template or multi-doc YAML separated by ---).
// Returns handle > 0 on success, 0 on error.
//
//export ProtonLoadTemplate
func ProtonLoadTemplate(data *C.char, length C.int) C.int {
	if data == nil || length <= 0 {
		return 0
	}
	goData := C.GoBytes(unsafe.Pointer(data), length)
	execOpts := &protocols.ExecuterOptions{Options: &protocols.Options{}}

	var tmpls []*template.Template
	docs := splitYAMLDocs(goData)
	for _, doc := range docs {
		tmpl, err := parseTemplate(doc, execOpts)
		if err != nil || tmpl == nil {
			continue
		}
		tmpls = append(tmpls, tmpl)
	}
	if len(tmpls) == 0 {
		return 0
	}

	return C.int(registerScanner(tmpls, execOpts))
}

// ProtonFindAll runs all patterns against data and returns findings as JSON.
// flags is a bitmask: 1=FullMatch, 2=SkipValidation, 4=BlockScan.
//
//export ProtonFindAll
func ProtonFindAll(handle C.int, data unsafe.Pointer, dataLen C.int, label *C.char, flags C.int) *C.char {
	if data == nil || dataLen <= 0 {
		return C.CString("[]")
	}
	scannersMu.RLock()
	s, ok := scanners[int(handle)]
	scannersMu.RUnlock()
	if !ok {
		return C.CString("[]")
	}

	goData := C.GoBytes(data, dataLen)
	goLabel := ""
	if label != nil {
		goLabel = C.GoString(label)
	}

	var opts []file.FindOption
	f := int(flags)
	if f&FlagFullMatch != 0 {
		opts = append(opts, file.WithFullMatch())
	}
	if f&FlagSkipValidation != 0 {
		opts = append(opts, file.WithSkipValidation())
	}
	if f&FlagBlockScan != 0 {
		opts = append(opts, file.WithBlockScan())
	}

	var findings []file.Finding
	for _, group := range s.Groups {
		findings = append(findings, s.FindAll(goData, goLabel, group, opts...)...)
	}

	if findings == nil {
		return C.CString("[]")
	}
	result, _ := json.Marshal(findings)
	return C.CString(string(result))
}

//export ProtonFreeScanner
func ProtonFreeScanner(handle C.int) {
	scannersMu.Lock()
	delete(scanners, int(handle))
	scannersMu.Unlock()
}

//export ProtonFreeString
func ProtonFreeString(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

// ─── Internal helpers ───

func registerScanner(tmpls []*template.Template, execOpts *protocols.ExecuterOptions) int {
	var inputs []file.Rule
	for _, tmpl := range tmpls {
		inputs = append(inputs, file.Rule{
			ID:       tmpl.Id,
			Name:     tmpl.Info.Name,
			Severity: tmpl.Info.Severity,
			Requests: tmpl.RequestsFile,
		})
	}

	scanner := file.NewScanner(inputs, execOpts)
	handle := int(atomic.AddInt64(&nextHandle, 1))
	scannersMu.Lock()
	scanners[handle] = scanner
	scannersMu.Unlock()
	return handle
}

func splitYAMLDocs(data []byte) [][]byte {
	parts := strings.Split(string(data), "\n---")
	result := make([][]byte, 0, len(parts))
	for _, p := range parts {
		trimmed := strings.TrimSpace(p)
		if len(trimmed) > 0 {
			result = append(result, []byte(trimmed))
		}
	}
	return result
}

func loadFromPath(path string, execOpts *protocols.ExecuterOptions) ([]*template.Template, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		tmpl, err := parseTemplate(data, execOpts)
		if err != nil {
			return nil, err
		}
		if tmpl == nil {
			return nil, nil
		}
		return []*template.Template{tmpl}, nil
	}

	var tmpls []*template.Template
	filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if !strings.HasSuffix(p, ".yaml") && !strings.HasSuffix(p, ".yml") {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		tmpl, err := parseTemplate(data, execOpts)
		if err != nil || tmpl == nil {
			return nil
		}
		tmpls = append(tmpls, tmpl)
		return nil
	})
	return tmpls, nil
}

func parseTemplate(data []byte, execOpts *protocols.ExecuterOptions) (*template.Template, error) {
	var tmpl template.Template
	if err := yaml.Unmarshal(data, &tmpl); err != nil {
		return nil, err
	}
	if len(tmpl.RequestsFile) == 0 {
		return nil, nil
	}
	if err := tmpl.Compile(execOpts); err != nil {
		return nil, err
	}
	return &tmpl, nil
}

func main() {}
