package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
)

func testFormModel(fields []FormField) formModel {
	prepared, err := prepareFormFields(fields, "Enabled", "Disabled")
	if err != nil {
		panic(err)
	}
	model := formModel{ctx: context.Background(), title: "Setup", intro: "Configure the service", fields: prepared, width: 80, height: 24, spinner: spinner.New(), styles: CurrentStyles("auto", false), msg: DefaultFormMessages(), unicode: true}
	model.resizeInputs()
	if !model.fields[0].definition.Toggle {
		model.fields[0].input.Focus()
	}
	return model
}

func TestFormModelMessageMergeAndASCII(t *testing.T) {
	merged := mergeFormMessages(FormMessages{Required: "Required now"})
	if merged.Required != "Required now" || merged.InvalidForm == "" || merged.Next == "" {
		t.Fatalf("merged form messages = %+v", merged)
	}
	plain := asciiFormMessages(DefaultFormMessages())
	if strings.ContainsAny(plain.SubmitComplete+plain.Continue, "…│→←✓✗") {
		t.Fatalf("ASCII form messages contain Unicode glyphs: %+v", plain)
	}
}

func TestFormModelUpdateNavigationValidationAndToggle(t *testing.T) {
	model := testFormModel([]FormField{{Name: "name", Label: "Name", Required: true}, {Name: "enabled", Label: "Enabled", Toggle: true}})
	updated, command := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	model = updated.(formModel)
	if command != nil || model.errText == "" || model.selected != 0 {
		t.Fatalf("required-field validation state = %+v command=%v", model, command)
	}
	model.fields[0].input.SetValue("service")
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyTab}))
	model = updated.(formModel)
	if model.selected != 1 {
		t.Fatalf("Tab selected field %d, want toggle", model.selected)
	}
	updated, _ = model.Update(tea.KeyPressMsg(tea.Key{Code: ' '}))
	model = updated.(formModel)
	if !model.fields[1].checked {
		t.Fatal("space did not toggle the selected option")
	}
	updated, command = model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	model = updated.(formModel)
	if !model.done || command == nil || model.values["name"] != "service" || model.values["enabled"] != "false" {
		t.Fatalf("completed form = %+v command=%v", model, command)
	}
}

func TestFormModelUpdateSubmitsAsyncAndHandlesMessages(t *testing.T) {
	model := testFormModel([]FormField{{Name: "name", Label: "Name", Value: "service"}})
	model.submit = func(context.Context, FormValues) (FormSubmitResult, error) {
		return FormSubmitResult{Message: "Saved"}, nil
	}
	updated, command := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	model = updated.(formModel)
	if !model.pending || model.resultID != 1 || command == nil {
		t.Fatalf("async submission state = %+v command=%v", model, command)
	}
	updated, _ = model.Update(formSpinnerMsg(1))
	model = updated.(formModel)
	if !model.spinnerOn {
		t.Fatal("current submission did not start its spinner")
	}
	updated, _ = model.Update(formSubmitMsg{id: 99, result: FormSubmitResult{Complete: true}})
	model = updated.(formModel)
	if !model.pending {
		t.Fatal("stale submission message changed pending state")
	}
	updated, _ = model.Update(formSubmitMsg{id: 1, err: errors.New("save failed\x1b[31m")})
	model = updated.(formModel)
	if model.pending || model.errText != "save failed" {
		t.Fatalf("submission error state = %+v", model)
	}
	updated, _ = model.Update(formSubmitMsg{id: 1, result: FormSubmitResult{Complete: true}})
	model = updated.(formModel)
	if !model.done || model.status != model.msg.SubmitComplete {
		t.Fatalf("submission completion state = %+v", model)
	}
}

func TestFormModelResizeViewsAndCancellation(t *testing.T) {
	model := testFormModel([]FormField{{Name: "a", Label: "Account", Help: "Account name"}, {Name: "enabled", Label: "Enabled", Toggle: true, Initial: true}})
	for width, height := range map[int]int{80: 24, 20: 3, 1: 1} {
		updated, _ := model.Update(tea.WindowSizeMsg{Width: width, Height: height})
		model = updated.(formModel)
		if model.width != max(1, width) || model.height != max(1, height) {
			t.Fatalf("resized model to %dx%d", model.width, model.height)
		}
		if view := model.View(); view.Content == "" || !view.AltScreen {
			t.Fatalf("form view = %+v", view)
		}
	}
	model.width, model.height, model.first, model.selected = 80, 10, 0, 1
	model.ensureFocusedVisible()
	if model.first < 0 || model.visibleFieldCount() < 1 {
		t.Fatalf("focused field visibility state = %+v", model)
	}
	updated, command := model.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	if _, ok := updated.(formModel); !ok || command == nil {
		t.Fatalf("Escape result = %T, %v", updated, command)
	}
	if _, err := Prompt(context.Background(), FormOptions{}); err == nil {
		t.Fatal("Prompt accepted an empty field list")
	}
}
