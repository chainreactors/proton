package file

import (
	"sort"
	"testing"

	"github.com/chainreactors/neutron/operators"
	"github.com/stretchr/testify/require"
)

// TestScanner_Prefilter_OverlappingLiterals is a regression test for a
// prefilter bug where a template whose literal (e.g. "BEGIN RSA PRIVATE KEY")
// is shadowed by a shorter literal from another loaded template (e.g. "BEGIN")
// was silently dropped from the scan. The line prefilter enumerated candidate
// templates with a non-overlapping leftmost-first Find loop, so a short literal
// sharing the start position masked the longer one and its template never ran.
//
// The shadowing templates are listed BEFORE the private-key template so their
// shorter literals win leftmost-first tie-breaking, which is exactly the
// condition that used to hide the private-key finding.
func TestScanner_Prefilter_OverlappingLiterals(t *testing.T) {
	dir := writeTempFiles(t, map[string]string{
		"key.txt": "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----\n",
	})

	shadowBegin := compileRequest(t, &Request{
		ID:         "kw-begin",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Extractors: []*operators.Extractor{{
				Part: "raw", Type: "regex", Regex: []string{`BEGIN`},
			}},
		},
	}, nil)

	shadowPrivate := compileRequest(t, &Request{
		ID:         "kw-private",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Extractors: []*operators.Extractor{{
				Part: "raw", Type: "regex", Regex: []string{`PRIVATE`},
			}},
		},
	}, nil)

	privateKey := compileRequest(t, &Request{
		ID:         "private-key",
		MaxSize:    "1Gb",
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Extractors: []*operators.Extractor{{
				Part: "raw", Type: "regex", Regex: []string{`BEGIN RSA PRIVATE KEY`},
			}},
		},
	}, nil)

	scanner := NewScanner([]Rule{
		makeRule("kw-begin", "Keyword BEGIN", "info", shadowBegin),
		makeRule("kw-private", "Keyword PRIVATE", "info", shadowPrivate),
		makeRule("private-key", "Private Key Detect", "high", privateKey),
	}, newTestOptions())

	findings := collectFindings(t, scanner, dir)

	ids := make([]string, 0, len(findings))
	for _, f := range findings {
		ids = append(ids, f.TemplateID)
	}
	sort.Strings(ids)
	require.Contains(t, ids, "private-key",
		"private-key template must fire even when its literal is shadowed by shorter literals; got %v", ids)
}
