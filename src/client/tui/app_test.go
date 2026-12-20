package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
)

func newTestModel(entries []Entry) model {
	input := textinput.New()
	m := model{
		ctx: context.Background(), title: "Actions", entries: entries,
		width: 80, height: 24, filter: input, spinner: spinner.New(),
		styles: CurrentStyles("auto", false), messages: DefaultMessages(),
		mouseEnabled: true, unicode: true,
	}
	m.rebuildFilter()
	return m
}

func TestNormalizeEntriesCleansAndRejectsInvalidIDs(t *testing.T) {
	entries, err := normalizeEntries([]Entry{{ID: " action ", Title: "\x1b[31mOpen\x1b[0m", Description: "first\nsecond"}})
	if err != nil || len(entries) != 1 || entries[0].ID != "action" || entries[0].Title != "Open" || entries[0].Description != "firstsecond" {
		t.Fatalf("normalized entries = %#v, err=%v", entries, err)
	}
	for _, invalid := range [][]Entry{{{ID: "", Title: "Open"}}, {{ID: "open", Title: "  "}}, {{ID: "same", Title: "One"}, {ID: "same", Title: "Two"}}} {
		if _, err := normalizeEntries(invalid); err == nil {
			t.Errorf("normalizeEntries(%#v) accepted invalid input", invalid)
		}
	}
}

func TestMessagesMergeAndASCIIConversion(t *testing.T) {
	messages := mergeMessages(Messages{Empty: "Custom"})
	if messages.Empty != "Custom" || messages.SearchPlaceholder == "" || messages.HelpTitle == "" || messages.AtRoot == "" {
		t.Fatalf("merged messages are incomplete: %+v", messages)
	}
	plain := asciiMessages(messages)
	if strings.ContainsAny(plain.HelpNavigation, "↑↓") || strings.Contains(plain.ActionRunning, "…") || !strings.Contains(plain.HelpNavigation, "up") {
		t.Fatalf("messages were not converted to ASCII: %+v", plain)
	}
}

func TestModelUpdateNavigationSearchHelpAndResize(t *testing.T) {
	m := newTestModel([]Entry{{ID: "one", Title: "Network", Description: "Configure DNS"}, {ID: "two", Title: "Account", Description: "Manage sign in"}})
	updated, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyDown}))
	m = updated.(model)
	if m.selected != 1 {
		t.Fatalf("down selected = %d", m.selected)
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnd}))
	m = updated.(model)
	if m.selected != 1 {
		t.Fatalf("end selected = %d", m.selected)
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: '?'}))
	m = updated.(model)
	if !m.showHelp {
		t.Fatal("help did not open")
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	m = updated.(model)
	if m.showHelp {
		t.Fatal("help did not close")
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: '/'}))
	m = updated.(model)
	if !m.searching {
		t.Fatal("search did not open")
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Text: "network", Code: tea.KeyExtended}))
	m = updated.(model)
	if len(m.filtered) != 1 || m.entries[m.filtered[0]].ID != "one" {
		t.Fatalf("search results = %#v", m.filtered)
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	m = updated.(model)
	if m.searching || len(m.filtered) != 2 {
		t.Fatalf("escape did not clear search: searching=%t filtered=%#v", m.searching, m.filtered)
	}
	updated, _ = m.Update(tea.WindowSizeMsg{Width: 0, Height: -1})
	m = updated.(model)
	if m.width != 1 || m.height != 1 {
		t.Fatalf("window dimensions = %dx%d", m.width, m.height)
	}
}

func TestModelActionsAndNestedViews(t *testing.T) {
	m := newTestModel([]Entry{{ID: "open", Title: "Open"}})
	updated, _ := m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEnter}))
	m = updated.(model)
	if m.status != "Open" {
		t.Fatalf("no-action selection status = %q", m.status)
	}
	m.action = func(context.Context, Entry) (ActionResult, error) {
		return ActionResult{View: &View{Title: "Details", Entries: []Entry{{ID: "back", Title: "Back action"}}}}, nil
	}
	command := m.selectEntry()
	if command == nil || !m.pending || m.actionID != 1 {
		t.Fatal("action did not enter pending state")
	}
	updated, _ = m.Update(showSpinnerMsg(m.actionID))
	m = updated.(model)
	if !m.spinnerOn {
		t.Fatal("spinner did not start for the current action")
	}
	updated, _ = m.Update(actionResultMsg{id: m.actionID + 1, result: ActionResult{Message: "stale"}})
	m = updated.(model)
	if !m.pending {
		t.Fatal("stale action result changed current state")
	}
	updated, _ = m.Update(actionResultMsg{id: m.actionID, result: ActionResult{View: &View{Title: "Details", Entries: []Entry{{ID: "back", Title: "Back action"}}}}})
	m = updated.(model)
	if m.title != "Details" || len(m.stack) != 1 || m.pending {
		t.Fatalf("nested view transition = title %q, stack %d, pending %t", m.title, len(m.stack), m.pending)
	}
	updated, _ = m.Update(tea.KeyPressMsg(tea.Key{Code: tea.KeyEscape}))
	m = updated.(model)
	if m.title != "Actions" || len(m.stack) != 0 {
		t.Fatalf("back transition = title %q, stack %d", m.title, len(m.stack))
	}
	updated, _ = m.Update(actionResultMsg{id: m.actionID, err: errors.New(" action failed \x1b[31m ")})
	m = updated.(model)
	if m.errorMessage != " action failed  " || m.pending {
		t.Fatalf("action failure state = error %q, pending %t", m.errorMessage, m.pending)
	}
	updated, _ = m.Update(actionResultMsg{id: m.actionID, result: ActionResult{View: &View{Title: " "}}})
	m = updated.(model)
	if m.errorMessage != "A nested view requires a title." {
		t.Fatalf("invalid nested view message = %q", m.errorMessage)
	}
}

func TestModelViewModesAndTextHelpers(t *testing.T) {
	entries := []Entry{{ID: "one", Title: "Network", Description: "Resolve names"}, {ID: "two", Title: "Accounts"}}
	m := newTestModel(entries)
	wide := m.View().Content
	if !strings.Contains(wide, "Network") || !strings.Contains(wide, "Resolve names") || !strings.Contains(wide, "navigate") {
		t.Fatalf("wide view omitted entries or help: %q", wide)
	}
	m.showHelp = true
	if view := m.View().Content; !strings.Contains(view, m.messages.HelpTitle) || !strings.Contains(view, m.messages.HelpNavigation) {
		t.Fatalf("help view is incomplete: %q", view)
	}
	m.showHelp, m.width, m.height = false, 20, 8
	if view := m.View().Content; !strings.Contains(view, "Network") || !strings.Contains(view, "1/2") {
		t.Fatalf("compact view omitted selection state: %q", view)
	}
	m.filtered = nil
	if view := m.View().Content; !strings.Contains(view, "No actions match") {
		t.Fatalf("empty-filter view = %q", view)
	}
	m.entries = nil
	if view := m.View().Content; !strings.Contains(view, "No actions are avai") {
		t.Fatalf("empty view = %q", view)
	}
	if got := truncateWidth("long text", 4); got != "lon…" {
		t.Fatalf("truncateWidth = %q", got)
	}
	if got := wrapText("one two three", 7); got != "one two\nthree" {
		t.Fatalf("wrapText = %q", got)
	}
	if got := truncateLines("one\ntwo\nthree", 2, 3); got != "one\n…" {
		t.Fatalf("truncateLines = %q", got)
	}
	if got := cleanText("line\x00text\x1b[31m!"); got != "linetext!" {
		t.Fatalf("cleanText = %q", got)
	}
}
