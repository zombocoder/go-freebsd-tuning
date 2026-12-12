package tuning

import (
	"bytes"
	"encoding/json"
	"fmt"

	"sigs.k8s.io/yaml"
)

// MaxDocumentBytes bounds a profile or plan document accepted by Parse
// functions. A full inventory is far smaller.
const MaxDocumentBytes = 16 << 20

// ParseProfile decodes a profile from JSON or YAML. Decoding is strict:
// unknown fields, duplicate keys and trailing data are errors, so a typo
// never silently becomes a default. It does not validate the values; see
// Validate.
func ParseProfile(data []byte) (Profile, error) {
	var p Profile
	return p, parseStrict(data, &p)
}

// ParseCapabilities decodes target capabilities from JSON or YAML, as
// written by tuningctl capture.
func ParseCapabilities(data []byte) (Capabilities, error) {
	var c Capabilities
	return c, parseStrict(data, &c)
}

// ParsePlan decodes a plan from JSON in canonical form, as Calculate's
// result is marshalled (indentation is free): the same keys, in the same
// order and case, each once, with the same number and string encoding.
// Anything else is refused, so the plan read is exactly the plan whose
// Digest was approved, whatever another JSON reader would make of the
// file. It also rejects settings whose status, phase, risk or
// reversibility is not one this package defines.
func ParsePlan(data []byte) (Plan, error) {
	var p Plan
	if len(data) > MaxDocumentBytes {
		return p, fmt.Errorf("%w: document of %d bytes exceeds %d", ErrInvalid, len(data), MaxDocumentBytes)
	}
	t := bytes.TrimSpace(data)
	if len(t) == 0 || t[0] != '{' {
		return p, fmt.Errorf("%w: a plan is a JSON object", ErrInvalid)
	}
	if err := parseStrict(data, &p); err != nil {
		return p, err
	}
	var in bytes.Buffer
	if err := json.Compact(&in, t); err != nil {
		return p, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	canon, err := json.Marshal(p)
	if err != nil {
		return p, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if !bytes.Equal(in.Bytes(), canon) {
		return p, fmt.Errorf("%w: the plan is not in canonical form (duplicate, reordered or differently written keys or values); use the file Calculate wrote", ErrInvalid)
	}
	for i, s := range p.Settings {
		_, phase := phaseOrder[s.Phase]
		switch {
		case s.Status != StatusChange && s.Status != StatusRecommend && s.Status != StatusSatisfied,
			!phase,
			s.Risk != RiskLow && s.Risk != RiskMedium && s.Risk != RiskHigh,
			s.Reversibility != Reversible && s.Reversibility != RebootToUndo && s.Reversibility != Irreversible:
			return p, fmt.Errorf("%w: settings[%d]: unknown status, phase, risk or reversibility", ErrInvalid, i)
		}
	}
	return p, nil
}

// parseStrict decodes JSON, or YAML converted to JSON (YAML anchors and
// aliases are expanded by the converter, which bounds them), into v.
func parseStrict(data []byte, v any) error {
	if len(data) > MaxDocumentBytes {
		return fmt.Errorf("%w: document of %d bytes exceeds %d", ErrInvalid, len(data), MaxDocumentBytes)
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		j, err := yaml.YAMLToJSONStrict(data)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalid, err)
		}
		if len(j) > 4*MaxDocumentBytes {
			return fmt.Errorf("%w: YAML expands beyond %d bytes", ErrInvalid, 4*MaxDocumentBytes)
		}
		data = j
	}
	if t := bytes.TrimSpace(data); len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return fmt.Errorf("%w: empty document", ErrInvalid)
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data after the document", ErrInvalid)
	}
	return nil
}
