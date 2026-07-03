package file

import (
	"testing"

	"github.com/chainreactors/neutron/operators"
	"github.com/stretchr/testify/require"
)

func repeatByte(c byte, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = c
	}
	return string(b)
}

type classCase struct {
	label     string
	content   string
	wantClass string
	wantNone  bool
}

func runClassCases(t *testing.T, scanner *Scanner, cases []classCase) {
	t.Helper()
	for _, tc := range cases {
		findings := scanner.ScanData([]byte(tc.content), tc.label, scanner.Groups[0])
		if tc.wantNone {
			require.Len(t, findings, 0, "%s: should have 0 findings", tc.label)
			continue
		}
		require.Len(t, findings, 1, "%s: should have exactly 1 finding", tc.label)
		require.Equal(t, tc.wantClass, findings[0].Class,
			"%s: expected class=%s got class=%s", tc.label, tc.wantClass, findings[0].Class)
	}
}

func TestFP_PrivateKey(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{
				"BEGIN OPENSSH PRIVATE KEY", "BEGIN PRIVATE KEY",
				"BEGIN RSA PRIVATE KEY", "BEGIN DSA PRIVATE KEY",
				"BEGIN EC PRIVATE KEY", "BEGIN PGP PRIVATE KEY BLOCK",
				"ssh-rsa", "ssh-dsa", "ssh-ed25519",
			}}},
			Extractors: []*operators.Extractor{{Type: "regex", Regex: []string{
				`-----BEGIN (?:OPENSSH |RSA |DSA |EC |PGP )?PRIVATE KEY(?: BLOCK)?-----`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("private-key", "Private Key Detect", "high", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "known_hosts-ssh-rsa", content: "github.com ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQC1234\n", wantClass: "match"},
		{label: "known_hosts-ssh-ed25519", content: "192.168.1.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHabc\n", wantClass: "match"},
		{label: "authorized_keys", content: "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDtest user@host\n", wantClass: "match"},
		{label: "pub-file", content: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5 user@laptop\n", wantClass: "match"},
		{label: "ssh-dsa-known", content: "gitlab.com ssh-dsa AAAAB3NzaC1kc3MAAACBAPabc\n", wantClass: "match"},
		{label: "crypto-lib-src", content: "// supported key types: ssh-rsa, ssh-ed25519, ecdsa-sha2\n", wantClass: "match"},
		{label: "openssl-doc", content: "To generate: openssl genpkey -> BEGIN PRIVATE KEY block\n", wantClass: "match"},
		{label: "rsa-pem", content: "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n", wantClass: "extract"},
		{label: "openssh-pem", content: "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n", wantClass: "extract"},
		{label: "ec-pem", content: "-----BEGIN EC PRIVATE KEY-----\nMHQCAQEEIBabc\n", wantClass: "extract"},
		{label: "generic-pem", content: "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM\n", wantClass: "extract"},
		{label: "pgp-key", content: "-----BEGIN PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG\n", wantClass: "extract"},
	})
}

func TestFP_LinkedIn(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{
				`(?i)linkedin.?(?:api|app|application|client|consumer|customer)?.?(?:id|identifier|key).{0,2}\s{0,20}.{0,2}\s{0,20}.{0,2}\b([a-z0-9]{12,14})\b`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("linkedin-client", "LinkedIn Client ID", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "profile-url-1", content: "Author: https://linkedin.com/in/johndoe12345\n", wantNone: true},
		{label: "profile-url-2", content: "- John Doe [LinkedIn](https://linkedin.com/in/janesmith678)\n", wantNone: true},
		{label: "company-url", content: "Follow us on LinkedIn: https://www.linkedin.com/company/example-corp\n", wantNone: true},
		{label: "readme-mention", content: "Connect on linkedin/in/developer123\n", wantNone: true},
		{label: "client-id-config", content: "LINKEDIN_CLIENT_ID=abc123def456\n", wantClass: "match"},
		{label: "client-key-env", content: "linkedin_client_key = xyz789abcdef\n", wantClass: "match"},
	})
}

func TestFP_S3Bucket(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "word", Words: []string{"amazonaws.com", "s3://", "amzn.mws"}}},
			Extractors: []*operators.Extractor{{Type: "regex", Name: "s3", Regex: []string{
				`(([a-zA-Z0-9._-]+\.s3|s3)[.-]+[a-zA-Z0-9._-]+|[a-zA-Z0-9._-]+\.s3|s3)\.amazonaws\.com`,
				`s3://[a-zA-Z0-9._-]+`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("spray-s3-bucket", "AWS S3 Bucket", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "faker-uifaces", content: "https://uifaces.s3.amazonaws.com/data/avatars.json\n", wantClass: "extract"},
		{label: "example-bucket", content: "https://examplebucket.s3.amazonaws.com/test\n", wantClass: "extract"},
		{label: "s3-protocol", content: "s3://company-secrets-prod/credentials.json\n", wantClass: "extract"},
		{label: "no-s3", content: "This is just regular text about storage\n", wantNone: true},
	})
}

func TestFP_GitHubToken(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "word", Words: []string{"ghp_", "github_pat_"}}},
			Extractors: []*operators.Extractor{{Type: "regex", Regex: []string{
				`ghp_[A-Za-z0-9_]{36}`, `github_pat_[A-Za-z0-9_]{82}`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("github-personal-token", "Github PAT", "high", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "truncated-ghp", content: "old_token = ghp_short\n", wantClass: "match"},
		{label: "docs-mention", content: "Tokens starting with ghp_ are classic PATs\n", wantClass: "match"},
		{label: "ghp-with-spaces", content: "ghp_ this is not a real token at all!!\n", wantClass: "match"},
		{label: "valid-classic-pat", content: "GITHUB_TOKEN=ghp_" + repeatByte('A', 36) + "\n", wantClass: "extract"},
		{label: "valid-fine-grained", content: "token=github_pat_" + repeatByte('B', 82) + "\n", wantClass: "extract"},
	})
}

func TestFP_FCM(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "word", Words: []string{"APA91b"}}},
			Extractors: []*operators.Extractor{{Type: "regex", Regex: []string{`[0-9]+:APA91b[A-Za-z0-9_-]{100,}`}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("fcm-api-key", "FCM Token", "medium", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "chrome-gcm-short", content: `{"gcm":{"registration_id":"APA91bshort_invalid"}}` + "\n", wantClass: "match"},
		{label: "sw-no-numeric-prefix", content: `"token":"abc:APA91bshortvalue"` + "\n", wantClass: "match"},
		{label: "real-fcm-token", content: `"push_token":"1234567890:APA91b` + repeatByte('X', 120) + `"` + "\n", wantClass: "extract"},
	})
}

func TestFP_OpenAI(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{`\b(sk-[a-zA-Z0-9]{48})\b`}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("openai-key", "OpenAI API Key", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "valid-openai-key", content: "OPENAI_API_KEY=sk-" + repeatByte('a', 48) + "\n", wantClass: "match"},
		{label: "short-sk", content: "OPENAI_KEY=sk-short\n", wantNone: true},
	})
}

func TestFP_AWSAccessKey(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{
				`(A3T[A-Z0-9]|AKIA|AGPA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("aws-access-key", "AWS Access Key", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "botocore-example", content: "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n", wantClass: "match"},
		{label: "real-key", content: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7REALKEY\n", wantClass: "match"},
		{label: "no-match", content: "access_key = NOTANAWSKEY12345678\n", wantNone: true},
	})
}

func TestFP_GoogleAPI(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{`AIza[0-9A-Za-z\-_]{35}`}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("google-api-key-file", "Google API key", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "valid-google-key", content: "GOOGLE_API_KEY=AIza" + repeatByte('X', 35) + "\n", wantClass: "match"},
		{label: "too-short", content: "key=AIzaShort\n", wantNone: true},
	})
}

func TestFP_Alibaba(t *testing.T) {
	req := &Request{
		Extensions: []string{"all"},
		Operators: operators.Operators{
			Matchers: []*operators.Matcher{{Type: "regex", Regex: []string{
				`(?i)\b((LTAI)(?i)[a-z0-9]{20})(?:['|\"|\n|\r|\s|` + "`" + `|;]|$)`,
			}}},
		},
	}
	compileRequest(t, req, nil)
	scanner := NewScanner([]Rule{makeRule("alibaba-key-id", "Alibaba Access Key", "info", req)}, newTestOptions())

	runClassCases(t, scanner, []classCase{
		{label: "valid-alibaba-ak", content: "ALIBABA_AK=LTAIabcdefghij1234567890\n", wantClass: "match"},
		{label: "no-ltai", content: "access_key=NOTANALIBABAKEY12345\n", wantNone: true},
	})
}

func TestFP_ValidatePlaceholders(t *testing.T) {
	cases := []struct {
		value  string
		likely bool
	}{
		{"test", false}, {"example", false}, {"CHANGEME", false},
		{"placeholder", false}, {"xxx", false}, {"aa", false},
		{"aaaaaaaaaa", false}, {"XXXXXXXXXX", false},
		{"sk-proj-abc123def456ghij", true},
		{"ghp_" + repeatByte('A', 36), true},
		{"AKIAIOSFODNN7REALKEY", true},
		{"hunter2", true}, {"s3cret99", true},
	}
	for _, tc := range cases {
		require.Equal(t, tc.likely, isLikelySecret(tc.value), "isLikelySecret(%q)", tc.value)
	}
}

func extractEvents(f Finding) []Event {
	var out []Event
	for _, ev := range f.Events {
		if ev.Type == "extract" {
			out = append(out, ev)
		}
	}
	return out
}
