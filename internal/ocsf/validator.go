// Package ocsf maps OCCTET enrichment results onto OCSF v1.3 Vulnerability
// Finding events (class_uid 2002) and validates them via ocsf-toolkit.
package ocsf

import (
	_ "embed"
	"fmt"

	"github.com/ocsf/ocsf-toolkit/eventpipeline"
	"github.com/ocsf/ocsf-toolkit/jsonish"
	"github.com/ocsf/ocsf-toolkit/validation"
)

//go:embed schema/ocsf-1.3.0-compiled.json
var compiledSchema []byte

// Validator validates OCSF events against the embedded compiled OCSF v1.3.0
// schema using the official ocsf-toolkit eventpipeline (zero reinvented
// validator logic).
type Validator struct {
	pipeline *eventpipeline.Pipeline
}

// NewValidator loads the embedded compiled OCSF v1.3.0 schema and builds the
// validation pipeline.
//
// Validation policy (mirrors the upstream OCSF validator convention): every
// validation code is reported at error level except missing *recommended*
// attributes, which the OCSF project treats as warnings. Error-level findings
// are what --strict-validate aborts on.
func NewValidator() (*Validator, error) {
	schema, issues, err := eventpipeline.NewSchemaFromBytes(compiledSchema)
	if err != nil {
		return nil, fmt.Errorf("loading embedded OCSF 1.3.0 schema: %w", err)
	}
	if len(issues) > 0 {
		return nil, fmt.Errorf("embedded OCSF schema initialization issues: %d", len(issues))
	}
	p, err := eventpipeline.NewPipeline(
		eventpipeline.WithSchema(schema),
		eventpipeline.WithValidation(
			eventpipeline.WithAllValidationLevels(validation.LevelError),
			eventpipeline.WithValidationLevel(validation.AttributeRecommendedMissing, validation.LevelWarning),
		),
	)
	if err != nil {
		return nil, fmt.Errorf("building OCSF validation pipeline: %w", err)
	}
	return &Validator{pipeline: p}, nil
}

// ValidationError reports ocsf-toolkit error-level findings for one event.
type ValidationError struct {
	Messages []string
}

func (e *ValidationError) Error() string {
	out := "OCSF v1.3 schema validation failed:"
	for _, m := range e.Messages {
		out += "\n  - " + m
	}
	return out
}

// Validate checks one event map; returns nil when zero error-level findings.
func (v *Validator) Validate(event jsonish.Map) error {
	res, err := v.pipeline.ProcessEvent(event)
	if err != nil {
		return fmt.Errorf("ocsf-toolkit processing error: %w", err)
	}
	vr := res.Validation()
	var msgs []string
	for _, f := range vr.Findings {
		if f.Level == validation.LevelError {
			msgs = append(msgs, fmt.Sprintf("%s: %s", f.Code, f.Message))
		}
	}
	if len(msgs) > 0 {
		return &ValidationError{Messages: msgs}
	}
	return nil
}
