//go:build ignore

package main

import (
	"regexp"
	"unsafe"
)

var compiled []*regexp.Regexp
var lastResult []byte

//export simple_alloc
func simple_alloc(size uint32) *byte {
	buf := make([]byte, size)
	return &buf[0]
}

//export simple_add_pattern
func simple_add_pattern(ptr *byte, length uint32) int32 {
	pattern := string(unsafe.Slice(ptr, length))
	re, err := regexp.Compile(pattern)
	if err != nil {
		return -1
	}
	compiled = append(compiled, re)
	return int32(len(compiled))
}

//export simple_match
func simple_match(ptr *byte, length uint32, outLen *uint32) *byte {
	content := string(unsafe.Slice(ptr, length))
	
	// Build result as simple text: "ruleidx:match\n"
	var result []byte
	for i, re := range compiled {
		matches := re.FindAllString(content, -1)
		for _, m := range matches {
			result = append(result, byte('0'+i))
			result = append(result, ':')
			result = append(result, m...)
			result = append(result, '\n')
		}
	}
	if len(result) == 0 {
		result = []byte("none\n")
	}
	lastResult = result
	*outLen = uint32(len(result))
	return &result[0]
}

func main() {}
