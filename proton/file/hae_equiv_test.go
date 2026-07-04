package file

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/chainreactors/neutron/operators"
	"github.com/chainreactors/neutron/protocols"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// haeRule mirrors HaE's rule model.
type haeRule struct {
	Name      string
	FRegex    string
	SRegex    string
	Format    string
	Color     string
	Sensitive bool
}

// haeMatch is a comparable result from either engine.
type haeMatch struct {
	Name  string
	Color string
	Data  []string
}

// ─── Raw engine (equivalent to HaE Java) ───

type rawRule struct {
	name   string
	color  string
	first  *regexp.Regexp
	second *regexp.Regexp
	group  int
}

func parseFormatGroupTest(format string) int {
	if format == "" || format == "{0}" {
		return 1
	}
	if len(format) == 3 && format[0] == '{' && format[2] == '}' {
		return int(format[1]-'0') + 1
	}
	return 1
}

func buildRawRules(rules []haeRule) []rawRule {
	var raw []rawRule
	for _, r := range rules {
		cr := rawRule{
			name:  r.Name,
			color: r.Color,
			group: parseFormatGroupTest(r.Format),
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
	return raw
}

func matchRaw(content string, rules []rawRule) []haeMatch {
	var results []haeMatch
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
			results = append(results, haeMatch{Name: r.name, Color: r.color, Data: vals})
		}
	}
	return results
}

// ─── Proton Scanner engine (mirrors cmd/hae) ───

type scannerMeta struct {
	name   string
	color  string
	sRegex *regexp.Regexp
}

func buildScannerEngine(rules []haeRule) (*Scanner, []scannerMeta) {
	execOpts := &protocols.ExecuterOptions{Options: &protocols.Options{}}
	var protonRules []Rule
	var meta []scannerMeta

	for _, r := range rules {
		pattern := r.FRegex
		if !r.Sensitive {
			pattern = "(?i)" + pattern
		}

		req := &Request{}
		req.Extensions = []string{"all"}
		req.Extractors = []*operators.Extractor{{
			Type:       "regex",
			Regex:      []string{pattern},
			RegexGroup: parseFormatGroupTest(r.Format),
		}}
		if err := req.Compile(execOpts); err != nil {
			continue
		}

		sm := scannerMeta{name: r.Name, color: r.Color}
		if r.SRegex != "" {
			sp := r.SRegex
			if !r.Sensitive {
				sp = "(?i)" + sp
			}
			if compiled, err := regexp.Compile(sp); err == nil {
				sm.sRegex = compiled
			}
		}

		protonRules = append(protonRules, Rule{
			ID:       strings.ToLower(r.Name),
			Name:     r.Name,
			Severity: "info",
			Requests: []*Request{req},
		})
		meta = append(meta, sm)
	}

	scanner := NewScanner(protonRules, execOpts)
	return scanner, meta
}

func matchScanner(content string, scanner *Scanner, meta []scannerMeta) []haeMatch {
	var results []haeMatch
	for _, group := range scanner.Groups {
		findings := scanner.FindAll([]byte(content), "http", group, WithFullMatch(), WithSkipValidation())
		for _, f := range findings {
			var sm scannerMeta
			for _, m := range meta {
				if f.TemplateName == m.name {
					sm = m
					break
				}
			}
			if sm.name == "" {
				sm = scannerMeta{name: f.TemplateName, color: "gray"}
			}

			seen := make(map[string]struct{})
			var vals []string
			for _, ev := range f.Events {
				val := ev.Value
				if val == "" {
					continue
				}
				if sm.sRegex != nil && !sm.sRegex.MatchString(val) {
					continue
				}
				if _, ok := seen[val]; !ok {
					seen[val] = struct{}{}
					vals = append(vals, val)
				}
			}
			if len(vals) > 0 {
				results = append(results, haeMatch{Name: sm.name, Color: sm.color, Data: vals})
			}
		}
	}
	return results
}

// ─── Equivalence assertion ───

func sortResults(results []haeMatch) {
	sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })
	for i := range results {
		sort.Strings(results[i].Data)
	}
}

func assertEquiv(t *testing.T, label string, rules []haeRule, content string) {
	t.Helper()

	rawRules := buildRawRules(rules)
	rawResults := matchRaw(content, rawRules)

	scanner, meta := buildScannerEngine(rules)
	scannerResults := matchScanner(content, scanner, meta)

	sortResults(rawResults)
	sortResults(scannerResults)

	require.Equal(t, len(rawResults), len(scannerResults),
		"%s: result count mismatch\nraw:     %+v\nscanner: %+v", label, rawResults, scannerResults)

	for i := range rawResults {
		assert.Equal(t, rawResults[i].Name, scannerResults[i].Name, "%s: name mismatch at %d", label, i)
		assert.Equal(t, rawResults[i].Color, scannerResults[i].Color, "%s: color mismatch at %d", label, i)
		assert.Equal(t, rawResults[i].Data, scannerResults[i].Data,
			"%s: data mismatch for rule %q\nraw:     %v\nscanner: %v", label, rawResults[i].Name, rawResults[i].Data, scannerResults[i].Data)
	}
}

// ─── Realistic HaE rule set (covers fingerprint / credential / info categories) ───

var comprehensiveRules = []haeRule{
	// ── Fingerprint ──
	{Name: "Shiro", FRegex: `(=deleteMe|rememberMe=)`, Format: "{0}", Color: "green", Sensitive: true},
	{Name: "Swagger UI", FRegex: `(swagger-ui\.html|Swagger UI|/api-docs)`, Format: "{0}", Color: "red", Sensitive: false},
	{Name: "Spring Boot Actuator", FRegex: `(/actuator/health|/actuator/env|/actuator/info)`, Format: "{0}", Color: "red", Sensitive: false},
	{Name: "PHP Info", FRegex: `(<title>phpinfo\(\)</title>|PHP Version)`, Format: "{0}", Color: "yellow", Sensitive: false},
	{Name: "Tomcat", FRegex: `(Apache Tomcat/[\d.]+)`, Format: "{0}", Color: "green", Sensitive: false},
	{Name: "Nginx", FRegex: `(nginx/[\d.]+)`, Format: "{0}", Color: "green", Sensitive: true},
	{Name: "IIS", FRegex: `(Microsoft-IIS/[\d.]+)`, Format: "{0}", Color: "green", Sensitive: true},
	{Name: "jQuery", FRegex: `(jquery[/-]v?([\d.]+))`, Format: "{0}", Color: "green", Sensitive: false},

	// ── Information extraction ──
	{Name: "Email", FRegex: `([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,5})`, Format: "{0}", Color: "yellow", Sensitive: false},
	{Name: "Internal IP", FRegex: `((10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))`, Format: "{0}", Color: "cyan", Sensitive: true},
	{Name: "Phone CN", FRegex: `(1[3-9]\d{9})`, Format: "{0}", Color: "yellow", Sensitive: true},
	{Name: "ID Card CN", FRegex: `([1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx])`, Format: "{0}", Color: "orange", Sensitive: true},
	{Name: "URL Path", FRegex: `(https?://[^\s"'<>]+)`, Format: "{0}", Color: "green", Sensitive: false},

	// ── Credential / secret ──
	{Name: "JWT", FRegex: `(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,})`, Format: "{0}", Color: "red", Sensitive: true},
	{Name: "AWS Access Key", FRegex: `(AKIA[0-9A-Z]{16})`, Format: "{0}", Color: "red", Sensitive: true},
	{Name: "GitHub PAT", FRegex: `(ghp_[A-Za-z0-9]{36})`, Format: "{0}", Color: "red", Sensitive: true},
	{Name: "Private Key", FRegex: `(-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----)`, Format: "{0}", Color: "red", Sensitive: true},
	{Name: "Password KV", FRegex: `(?:password|passwd|pwd)\s*[=:]\s*["']?(\S+)["']?`, Format: "{0}", Color: "orange", Sensitive: false},
	{Name: "Bearer Token", FRegex: `(Bearer\s+[A-Za-z0-9_\-.~+/]+=*)`, Format: "{0}", Color: "red", Sensitive: true},

	// ── With s_regex (post-filter) ──
	{Name: "API Key Filtered", FRegex: `(?:api_key|apikey|api-key)\s*[=:]\s*["']?([A-Za-z0-9_\-]+)["']?`,
		SRegex: `[A-Za-z0-9]{12,}`, Format: "{0}", Color: "red", Sensitive: false},
	{Name: "Secret Filtered", FRegex: `(?:secret|token)\s*[=:]\s*["']?([^\s"']+)["']?`,
		SRegex: `^[A-Za-z0-9+/=_\-]{16,}$`, Format: "{0}", Color: "red", Sensitive: false},

	// ── Format group variations ──
	{Name: "Set-Cookie Value", FRegex: `Set-Cookie:\s*(\S+)`, Format: "{0}", Color: "yellow", Sensitive: true},
	{Name: "Header KV", FRegex: `(X-[A-Za-z-]+):\s*(\S+)`, Format: "{1}", Color: "green", Sensitive: true},

	// ── No capture group ──
	{Name: "Debug Mode", FRegex: `DEBUG|TRACE|debug_mode=true`, Format: "{0}", Color: "yellow", Sensitive: false},
}

// ─── Diverse HTTP content samples ───

var httpSamples = []struct {
	name    string
	content string
}{
	{
		name: "response-fingerprint",
		content: "HTTP/1.1 200 OK\r\n" +
			"Server: nginx/1.24.0\r\n" +
			"Set-Cookie: rememberMe=deleteMe; Path=/; HttpOnly\r\n" +
			"X-Powered-By: Express\r\n" +
			"X-Request-Id: abc-123-def\r\n" +
			"Content-Type: text/html\r\n\r\n" +
			`<html><head><title>Swagger UI</title></head>` +
			`<body><script src="/static/jquery-3.6.0.min.js"></script>` +
			`<p>Contact: admin@example.com</p></body></html>`,
	},
	{
		name: "response-credentials",
		content: "HTTP/1.1 200 OK\r\n" +
			"Content-Type: application/json\r\n" +
			"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig\r\n\r\n" +
			`{"api_key": "AKIAIOSFODNN7EXAMPLE", "secret": "wJalrXUtnFEMI_K7MDENG_bPxRfiCYEXAMPLEKEY",` +
			` "password": "hunter2", "token": "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij",` +
			` "db_host": "192.168.1.100:3306", "api_host": "10.0.0.50:8080"}`,
	},
	{
		name: "response-chinese-info",
		content: "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n" +
			"<html><body>" +
			`<p>联系电话: 13800138000</p>` +
			`<p>身份证号: 110101199001011234</p>` +
			`<p>邮箱: zhangsan@company.cn</p>` +
			`<p>内网地址: http://172.16.0.100:8080/api/v1</p>` +
			"</body></html>",
	},
	{
		name: "response-spring-boot",
		content: "HTTP/1.1 200 OK\r\n" +
			"Server: Apache Tomcat/9.0.75\r\n" +
			"Content-Type: application/json\r\n\r\n" +
			`{"status":"UP","components":{"db":{"status":"UP"}}}` + "\n" +
			"# config\n" +
			"spring.datasource.password = s3cr3t_db_p4ss\n" +
			"api_key: \"sk_live_AbCdEfGhIjKlMnOpQrSt\"\n" +
			"secret = short\n" +
			"apikey = AB\n" +
			"/actuator/health\n" +
			"/actuator/env\n",
	},
	{
		name: "response-private-key",
		content: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" +
			"-----BEGIN RSA PRIVATE KEY-----\n" +
			"MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF068v...\n" +
			"-----END RSA PRIVATE KEY-----\n" +
			"debug_mode=true\n" +
			"TRACE: connection pool initialized\n",
	},
	{
		name: "response-no-match",
		content: "HTTP/1.1 404 Not Found\r\n" +
			"Content-Type: text/plain\r\n" +
			"Content-Length: 14\r\n\r\n" +
			"Page not found",
	},
	{
		name: "response-empty-body",
		content: "HTTP/1.1 204 No Content\r\n" +
			"Server: caddy\r\n\r\n",
	},
	{
		name: "response-multiline-json",
		content: "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" +
			"{\n" +
			`  "users": [` + "\n" +
			`    {"email": "user1@test.org", "phone": "13912345678"},` + "\n" +
			`    {"email": "user2@test.org", "phone": "13887654321"}` + "\n" +
			"  ],\n" +
			`  "server": "10.0.0.1",` + "\n" +
			`  "debug": "DEBUG enabled"` + "\n" +
			"}\n",
	},
	{
		name: "response-dense-secrets",
		content: "HTTP/1.1 200 OK\r\n\r\n" +
			"password=abc\n" +
			"PASSWORD = hunter2_strong\n" +
			"passwd: \"p@ss\"\n" +
			"pwd=short\n" +
			"api_key = \"AKIAIOSFODNN7EXAMPLE\"\n" +
			"API-KEY: test123\n" +
			"secret: AABBCCDD11223344\n" +
			"secret: ab\n" +
			"token = 'eyJhbGciOiJIUzI1NiJ9.eyJhZG1pbiI6dHJ1ZX0.signature_here'\n",
	},
	{
		name: "response-duplicate-values",
		content: "HTTP/1.1 200 OK\r\n\r\n" +
			"192.168.1.1\n192.168.1.1\n192.168.1.1\n" +
			"admin@example.com\nadmin@example.com\n" +
			"10.0.0.1 10.0.0.1 10.0.0.1\n",
	},
	{
		name: "response-iis-phpinfo",
		content: "HTTP/1.1 200 OK\r\n" +
			"Server: Microsoft-IIS/10.0\r\n" +
			"X-AspNet-Version: 4.0.30319\r\n\r\n" +
			"<html><head><title>phpinfo()</title></head>" +
			"<body>PHP Version 8.2.10</body></html>",
	},
	{
		name: "request-with-cookies",
		content: "GET /api/user HTTP/1.1\r\n" +
			"Host: app.example.com\r\n" +
			"Cookie: rememberMe=test; JSESSIONID=ABCDEF1234567890\r\n" +
			"Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJhcHAiLCJleHAiOjk5OTk5OTk5OTl9.long_sig\r\n\r\n",
	},
}

// ─── Comprehensive equivalence test ───

func TestHaEEquiv_Comprehensive(t *testing.T) {
	rawRules := buildRawRules(comprehensiveRules)
	scanner, meta := buildScannerEngine(comprehensiveRules)

	for _, sample := range httpSamples {
		t.Run(sample.name, func(t *testing.T) {
			rawResults := matchRaw(sample.content, rawRules)
			scannerResults := matchScanner(sample.content, scanner, meta)

			sortResults(rawResults)
			sortResults(scannerResults)

			require.Equal(t, len(rawResults), len(scannerResults),
				"result count mismatch\nraw:     %s\nscanner: %s",
				formatResults(rawResults), formatResults(scannerResults))

			for i := range rawResults {
				assert.Equal(t, rawResults[i].Name, scannerResults[i].Name, "name mismatch at %d", i)
				assert.Equal(t, rawResults[i].Color, scannerResults[i].Color, "color mismatch at %d", i)
				assert.Equal(t, rawResults[i].Data, scannerResults[i].Data,
					"data mismatch for rule %q\nraw:     %v\nscanner: %v",
					rawResults[i].Name, rawResults[i].Data, scannerResults[i].Data)
			}
		})
	}
}

// TestHaEEquiv_AllRulesAllSamples runs every rule individually against every sample
// to catch per-rule divergence that multi-rule tests might mask.
func TestHaEEquiv_AllRulesAllSamples(t *testing.T) {
	for _, rule := range comprehensiveRules {
		for _, sample := range httpSamples {
			label := fmt.Sprintf("%s/%s", rule.Name, sample.name)
			t.Run(label, func(t *testing.T) {
				singleRule := []haeRule{rule}
				assertEquiv(t, label, singleRule, sample.content)
			})
		}
	}
}

// ─── Targeted equivalence tests ───

func TestHaEEquiv_BasicRegex(t *testing.T) {
	rules := []haeRule{{
		Name: "Email", FRegex: `([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,5})`,
		Format: "{0}", Color: "yellow", Sensitive: false,
	}}
	content := "Contact: admin@example.com and user@test.org for info."
	assertEquiv(t, "basic-email", rules, content)
}

func TestHaEEquiv_CaseInsensitive(t *testing.T) {
	rules := []haeRule{{
		Name: "Swagger", FRegex: `(swagger-ui\.html|Swagger UI)`,
		Format: "{0}", Color: "red", Sensitive: false,
	}}
	content := "<html><title>SWAGGER UI</title><body>Visit swagger-ui.html</body></html>"
	assertEquiv(t, "case-insensitive", rules, content)
}

func TestHaEEquiv_CaseSensitive(t *testing.T) {
	rules := []haeRule{{
		Name: "Shiro", FRegex: `(=deleteMe|rememberMe=)`,
		Format: "{0}", Color: "green", Sensitive: true,
	}}
	assertEquiv(t, "sensitive-match", rules, "Set-Cookie: rememberMe=deleteMe; Path=/")
	assertEquiv(t, "sensitive-no-match", rules, "Set-Cookie: REMEMBERME=deleteme; Path=/")
}

func TestHaEEquiv_SRegexFilter(t *testing.T) {
	rules := []haeRule{{
		Name: "SecretKey", FRegex: `(?:secret_key|api_key)\s*[=:]\s*["']?(\S+)["']?`,
		SRegex: `[A-Za-z0-9]{8,}`,
		Format: "{0}", Color: "red", Sensitive: false,
	}}

	assertEquiv(t, "s_regex-pass", rules, `secret_key = "AbCdEf12345678"`)
	assertEquiv(t, "s_regex-reject-short", rules, `secret_key = "abc"`)
	assertEquiv(t, "s_regex-reject-special", rules, `api_key: "!@#$%^&*"`)
}

func TestHaEEquiv_FormatGroup(t *testing.T) {
	rules := []haeRule{{
		Name: "KV", FRegex: `(password|secret)\s*=\s*(\S+)`,
		Format: "{1}", Color: "orange", Sensitive: true,
	}}
	content := "password = hunter2\nsecret = s3cr3t"
	assertEquiv(t, "format-group-1", rules, content)
}

func TestHaEEquiv_NoCapture(t *testing.T) {
	rules := []haeRule{{
		Name: "Pattern", FRegex: `deleteMe`,
		Format: "{0}", Color: "green", Sensitive: true,
	}}
	content := "Cookie: rememberMe=deleteMe; Path=/"
	assertEquiv(t, "no-capture-group", rules, content)
}

func TestHaEEquiv_MultiLine(t *testing.T) {
	rules := []haeRule{{
		Name: "IP", FRegex: `((?:10|192\.168)\.\d{1,3}\.\d{1,3})`,
		Format: "{0}", Color: "cyan", Sensitive: true,
	}}
	content := "Server: 10.0.0.1\r\nX-Backend: 192.168.1.100\r\n\r\nBody with 10.255.255.255"
	assertEquiv(t, "multi-line", rules, content)
}

func TestHaEEquiv_NoMatch(t *testing.T) {
	rules := []haeRule{{
		Name: "JWT", FRegex: `(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9._-]{10,})`,
		Format: "{0}", Color: "green", Sensitive: true,
	}}
	content := "no tokens here at all"
	assertEquiv(t, "no-match", rules, content)
}

func TestHaEEquiv_Dedup(t *testing.T) {
	rules := []haeRule{{
		Name: "IP", FRegex: `((?:10|192\.168)\.\d{1,3}\.\d{1,3})`,
		Format: "{0}", Color: "cyan", Sensitive: true,
	}}
	content := "192.168.1.1\n192.168.1.1\n192.168.1.1\n10.0.0.1"
	assertEquiv(t, "dedup", rules, content)
}

func TestHaEEquiv_MultiRule(t *testing.T) {
	rules := []haeRule{
		{Name: "Email", FRegex: `([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,5})`,
			Format: "{0}", Color: "yellow", Sensitive: false},
		{Name: "IP", FRegex: `((?:10|192\.168)\.\d{1,3}\.\d{1,3})`,
			Format: "{0}", Color: "cyan", Sensitive: true},
		{Name: "Shiro", FRegex: `(=deleteMe|rememberMe=)`,
			Format: "{0}", Color: "green", Sensitive: true},
	}
	content := "Set-Cookie: rememberMe=deleteMe\r\nContent-Type: text/html\r\n\r\n" +
		"<html>Contact: admin@example.com, IP: 192.168.1.100</html>"
	assertEquiv(t, "multi-rule", rules, content)
}

func TestHaEEquiv_JavaTestCases(t *testing.T) {
	rules := []haeRule{
		{Name: "Shiro", FRegex: `(=deleteMe|rememberMe=)`,
			Format: "{0}", Color: "green", Sensitive: true},
		{Name: "Swagger UI", FRegex: `(swagger-ui\.html|Swagger UI)`,
			Format: "{0}", Color: "red", Sensitive: false},
		{Name: "Email", FRegex: `([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,5})`,
			Format: "{0}", Color: "yellow", Sensitive: false},
		{Name: "Internal IP", FRegex: `((10\.\d{1,3}\.\d{1,3}\.\d{1,3})|(192\.168\.\d{1,3}\.\d{1,3}))`,
			Format: "{0}", Color: "cyan", Sensitive: true},
	}

	header := "Set-Cookie: rememberMe=deleteMe; Path=/\r\nContent-Type: text/html"
	body := "<html><title>Swagger UI</title><body>Contact: admin@example.com, IP: 192.168.1.100</body></html>"
	firstLine := "HTTP/1.1 200 OK"
	content := firstLine + "\r\n" + header + "\r\n\r\n" + body

	assertEquiv(t, "java-test-response", rules, content)
}

func TestHaEEquiv_SRegexOnExtractedValue(t *testing.T) {
	rules := []haeRule{{
		Name:   "FilteredKey",
		FRegex: `api_key\s*=\s*"([^"]+)"`,
		SRegex: `^[A-Z]`,
		Format: "{0}", Color: "red", Sensitive: true,
	}}

	assertEquiv(t, "s_regex-value-uppercase", rules, `api_key = "ABCdef123"`)
	assertEquiv(t, "s_regex-value-lowercase", rules, `api_key = "abcdef123"`)
	assertEquiv(t, "s_regex-mixed", rules,
		`api_key = "ABCdef123" and api_key = "lowercase" and api_key = "Upper"`)
}

func TestHaEEquiv_EmptyValue(t *testing.T) {
	rules := []haeRule{{
		Name: "EmptyCapture", FRegex: `token=(\S*)`,
		Format: "{0}", Color: "yellow", Sensitive: true,
	}}
	assertEquiv(t, "empty-capture", rules, "token= next=value")
	assertEquiv(t, "non-empty-capture", rules, "token=abc123")
}

// ─── Helpers ───

func formatResults(results []haeMatch) string {
	var parts []string
	for _, r := range results {
		parts = append(parts, fmt.Sprintf("{%s: %v}", r.Name, r.Data))
	}
	return "[" + strings.Join(parts, ", ") + "]"
}
