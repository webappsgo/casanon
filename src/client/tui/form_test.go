package tui

import (
	"errors"
	"testing"

	"charm.land/bubbles/v2/textinput"
)

func TestPrepareFormFieldsMasksSecretsAndSetsToggleDefaults(t *testing.T) {
	fields, err := prepareFormFields([]FormField{
		{Name: "token", Label: "API token", Value: "secret", Secret: true},
		{Name: "save", Label: "Save", Toggle: true, Initial: true},
	}, "Enabled", "Disabled")
	if err != nil {
		t.Fatal(err)
	}
	if fields[0].input.Value() != "secret" || fields[0].input.EchoMode != textinput.EchoPassword {
		t.Fatalf("secret input = %#v, want secret value with password echo", fields[0].input)
	}
	if !fields[1].checked || fields[1].definition.OnLabel != "Enabled" || fields[1].definition.OffLabel != "Disabled" {
		t.Fatalf("toggle = %#v, want enabled default and localized labels", fields[1])
	}
}

func TestPrepareFormFieldsRejectsMissingAndDuplicateIdentifiers(t *testing.T) {
	tests := []struct {
		name   string
		fields []FormField
	}{
		{name: "missing name", fields: []FormField{{Label: "Name"}}},
		{name: "missing label", fields: []FormField{{Name: "name"}}},
		{name: "duplicate", fields: []FormField{{Name: "name", Label: "First"}, {Name: "name", Label: "Second"}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := prepareFormFields(test.fields, "On", "Off"); err == nil {
				t.Fatal("prepareFormFields() succeeded, want validation error")
			}
		})
	}
}

func TestFormToggleValuesAndTypedBoolAccessor(t *testing.T) {
	values := FormValues{"save": "true", "default": "false", "invalid": "yes"}
	if enabled, ok := values.Bool("save"); !ok || !enabled {
		t.Fatalf("Bool(save) = %t, %t; want true, true", enabled, ok)
	}
	if enabled, ok := values.Bool("default"); !ok || enabled {
		t.Fatalf("Bool(default) = %t, %t; want false, true", enabled, ok)
	}
	if _, ok := values.Bool("invalid"); ok {
		t.Fatal("Bool(invalid) succeeded for a non-boolean value")
	}

	model := formModel{fields: []formFieldState{
		{definition: FormField{Name: "save", Toggle: true}, checked: true},
		{definition: FormField{Name: "token"}},
	}}
	if got := model.toggleValues(); len(got) != 1 || !got["save"] {
		t.Fatalf("toggleValues() = %#v, want only enabled save toggle", got)
	}
	model.fields[0].checked = false
	if value, ok := model.formValues()["save"]; !ok || value != "false" {
		t.Fatalf("formValues()[save] = %q, %t; want false, true", value, ok)
	}
}

func TestValidateCurrentRequiredAndCustomValidation(t *testing.T) {
	model := formModel{
		fields: []formFieldState{{
			definition: FormField{Name: "url", Label: "Server URL", Required: true, Validate: func(value string) error {
				if value != "https://service.example" {
					return errors.New("must use HTTPS")
				}
				return nil
			}},
		}},
		msg: DefaultFormMessages(),
	}
	if model.validateCurrent() || model.errText == "" {
		t.Fatal("empty required field passed validation")
	}
	model.fields[0].input.SetValue("http://service.example")
	if model.validateCurrent() || model.errText != "Server URL: must use HTTPS" {
		t.Fatalf("custom validation result = %q; want HTTPS error", model.errText)
	}
	model.fields[0].input.SetValue("https://service.example")
	if !model.validateCurrent() {
		t.Fatalf("valid field failed validation: %s", model.errText)
	}
}
