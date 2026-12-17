package provisioning

import (
	"strings"
	"testing"
)

func TestSecurityRepositoriesRetainLegacySettingsWithIndependentHTTPS(t *testing.T) {
	for _, version := range []string{"3.22.3", "3.23.0", "3.24.4", "3.25.0", "3.25.1", "3.25.10"} {
		branch := version[:4]
		base := "dl-cdn.alpinelinux.org/alpine/v" + branch + "/"
		for _, protocol := range []string{"http://", "https://"} {
			input := "# owner configuration\n" + protocol + base + "main\n" + protocol + base + "community\n"
			output, err := reviewedSecurityRepositories(version, input)
			if err != nil || output != "https://"+base+"main\nhttps://"+base+"community\n" {
				t.Fatal("original official endpoint was not upgraded for the transaction", output, err)
			}
		}
	}
	for _, source := range []string{"", "# empty\n", "https://dl-cdn.alpinelinux.org/alpine/edge/main", "https://dl-cdn.alpinelinux.org/alpine/v3.23/main", "http://example.com/alpine/v3.24/main", "@custom https://dl-cdn.alpinelinux.org/alpine/v3.24/main", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main?untrusted=1", "dl-cdn.alpinelinux.org/alpine/v3.24/main", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main\nhttp://dl-cdn.alpinelinux.org/alpine/v3.24/main"} {
		if _, err := reviewedSecurityRepositories("3.24.4", source); err == nil {
			t.Fatal("unreviewed or ambiguous source accepted", source)
		}
	}
	if _, err := reviewedSecurityRepositories("3.21.0", "https://dl-cdn.alpinelinux.org/alpine/v3.21/main"); err == nil {
		t.Fatal("unsupported branch accepted")
	}
}

func TestSecurityRepositoriesStable325OfficialCDNAndAliasProtection(t *testing.T) {
	const current = "https://cdn.alpinelinux.org/v3.25/"
	const legacy = "https://dl-cdn.alpinelinux.org/alpine/v3.25/"
	for _, source := range []string{current + "main\n" + current + "community\n", legacy + "main\n" + current + "community\n", current + "main\n" + legacy + "community\n"} {
		output, err := reviewedSecurityRepositories("3.25.1\n", source)
		if err != nil || output != legacy+"main\n"+legacy+"community\n" {
			t.Fatal("original signed stable CDN configuration rejected", output, err)
		}
	}
	for _, source := range []string{current + "main\n" + legacy + "main\n", current + "main?untrusted=1", current + "main#extra", current + "testing", "http://cdn.alpinelinux.org/v3.25/main", "https://cdn.alpinelinux.org/v3.24/main", "https://cdn.alpinelinux.org/alpine/v3.25/main", "https://cdn.alpinelinux.org.evil.invalid/v3.25/main", "https://private@cdn.alpinelinux.org/v3.25/main", "https://cdn.alpinelinux.org:443/v3.25/main"} {
		if _, err := reviewedSecurityRepositories("3.25.1", source); err == nil {
			t.Fatal("duplicate or unreviewed CDN source accepted", source)
		}
	}
	if _, err := reviewedSecurityRepositories("3.24.4", "https://cdn.alpinelinux.org/v3.24/main\n"); err == nil {
		t.Fatal("stable 3.25 CDN support changed the historical branch policy")
	}
}

func TestSecurityRepositoriesStable325RejectsDevelopmentAndCrossBranch(t *testing.T) {
	const official = "https://dl-cdn.alpinelinux.org/alpine/v3.25/main\n"
	for _, release := range []string{"3.25", "3.25.0_alpha1", "3.25.0_rc1", "3.25.01", "3.25.1.0", "3.25.1\nedge", "3.25.1;exit 0", "3.26.1"} {
		if _, err := reviewedSecurityRepositories(release, official); err == nil {
			t.Fatal("unreviewed release accepted", release)
		}
	}
	for _, source := range []string{"", "# empty\n", "https://dl-cdn.alpinelinux.org/alpine/edge/main", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main", "http://example.com/alpine/v3.25/main", "@custom " + official, strings.TrimSpace(official) + "?untrusted=1", strings.TrimPrefix(official, "https://"), official + "http://dl-cdn.alpinelinux.org/alpine/v3.25/main\n"} {
		if _, err := reviewedSecurityRepositories("3.25.1", source); err == nil {
			t.Fatal("unreviewed stable source accepted", source)
		}
	}
}
