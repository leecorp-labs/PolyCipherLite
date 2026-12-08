package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
)

// ParseJSON reads a policy from JSON ({"Tables":[...]} with the field names
// of Policy, Table and Column), refusing unknown fields, and validates it.
func ParseJSON(data []byte) (Policy, error) {
	var p Policy
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return Policy{}, fmt.Errorf("%w: %w", ErrInvalidPolicy, err)
	}
	return p, p.Validate()
}
