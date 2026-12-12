package tuning

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestParseProfileYAMLEqualsJSON(t *testing.T) {
	y, _ := os.ReadFile("testdata/workload-api-gateway.yaml")
	j, _ := os.ReadFile("testdata/profile-api-gateway.json")
	py, err := ParseProfile(y)
	if err != nil {
		t.Fatal(err)
	}
	pj, err := ParseProfile(j)
	if err != nil {
		t.Fatal(err)
	}
	py.Hardware, pj.Hardware = hostProfile(t).Hardware, hostProfile(t).Hardware
	py.Target, pj.Target = hostProfile(t).Target, hostProfile(t).Target
	a, b := mustPlan(t, py), mustPlan(t, pj)
	if a.ID != b.ID {
		t.Error("YAML and JSON profiles plan differently")
	}
}

func TestParseStrict(t *testing.T) {
	for name, doc := range map[string]string{
		"unknown json":   `{"schema_version":"1","rol":"api-gateway"}`,
		"unknown yaml":   "schema_version: \"1\"\nworkload:\n  client: 5\n",
		"duplicate yaml": "role: api-gateway\nrole: router\n",
		"trailing json":  `{"schema_version":"1"} {"x":1}`,
		"wrong type":     "workload:\n  clients: many\n",
		"negative":       "workload:\n  clients: -1\n",
		"empty":          "",
	} {
		if _, err := ParseProfile([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	big := strings.Repeat(" ", MaxDocumentBytes+1)
	if _, err := ParseProfile([]byte(big)); !errors.Is(err, ErrInvalid) {
		t.Error("oversized document accepted")
	}
	// A billion-laughs document must fail or stay bounded, never explode.
	bomb := "a: &a [\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\",\"x\"]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b]\nd: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e]\ng: [*f,*f,*f,*f,*f,*f,*f,*f,*f]\n"
	if _, err := ParseProfile([]byte(bomb)); err == nil {
		t.Error("alias bomb accepted")
	}
}

func TestParseCapabilitiesAndPlan(t *testing.T) {
	b, _ := os.ReadFile("testdata/capabilities-15.1-amd64.json")
	c, err := ParseCapabilities(b)
	if err != nil || c.OSRelDate != 1501000 {
		t.Fatal(err)
	}
	g, _ := os.ReadFile("testdata/golden/plan-api-gateway-host.json")
	p, err := ParsePlan(g)
	if err != nil || p.ID == "" || len(p.Settings) == 0 {
		t.Fatal(err)
	}
	// Only the canonical form is read: no duplicate, reordered or
	// differently cased keys, whatever whitespace.
	var compact bytes.Buffer
	json.Compact(&compact, g)
	if _, err := ParsePlan(compact.Bytes()); err != nil {
		t.Errorf("compact form refused: %v", err)
	}
	for name, doc := range map[string]string{
		"duplicate key": strings.Replace(string(g), `"feasible": true,`, `"feasible": false, "feasible": true,`, 1),
		"key case":      strings.Replace(string(g), `"feasible":`, `"Feasible":`, 1),
		"reordered":     strings.Replace(strings.Replace(string(g), `"role": "api-gateway",`, ``, 1), `"feasible": true,`, `"feasible": true, "role": "api-gateway",`, 1),
		"escaped":       strings.Replace(string(g), `"api-gateway"`, `"api\u002dgateway"`, 1),
		"yaml":          "id: x\n",
	} {
		if _, err := ParsePlan([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	for _, bad := range []string{`"risk": "low"`, `"status": "satisfied"`, `"phase": "loader"`, `"reversibility": "reboot"`} {
		k := strings.SplitN(bad, ":", 2)[0]
		doc := strings.Replace(string(g), bad, k+`: "x\ny"`, 1)
		if doc == string(g) {
			t.Fatalf("golden lacks %s", bad)
		}
		if _, err := ParsePlan([]byte(doc)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted: %v", k, err)
		}
	}
}

func FuzzParseProfile(f *testing.F) {
	y, _ := os.ReadFile("testdata/workload-api-gateway.yaml")
	f.Add(y)
	f.Add([]byte(`{"schema_version":"1"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseProfile(b)
		if err != nil {
			return
		}
		NewEngine().Calculate(ctx, p)
	})
}

// FuzzPlanFile feeds arbitrary plan files to everything that reads them.
func FuzzPlanFile(f *testing.F) {
	g, _ := os.ReadFile("testdata/golden/plan-api-gateway-host.json")
	f.Add(g)
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParsePlan(b)
		if err != nil {
			return
		}
		e := NewEngine()
		e.CheckPlan(p)
		e.Explain(p)
		for _, fm := range []ExportFormat{FormatLoaderConf, FormatSysctlConf} {
			out, _, _ := Export(p, fm, ExportOptions{IncludeRecommended: true})
			for _, line := range strings.Split(string(out), "\n") {
				if line != "" && !strings.HasPrefix(line, "#") && strings.Count(line, "=") != 1 {
					t.Fatalf("bad line %q", line)
				}
			}
		}
		CheckPair(p, p)
	})
}
