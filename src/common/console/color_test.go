package console

import "testing"

func TestColorDecision(t *testing.T) {
	force := true
	disabled := false
	for _, test := range []struct {
		name       string
		tty        bool
		noColor    string
		term       string
		force      *bool
		configured *bool
		want       bool
	}{
		{name: "automatic terminal", tty: true, term: "xterm-256color", want: true},
		{name: "pipe", tty: false, term: "xterm-256color", force: &force},
		{name: "NO_COLOR wins", tty: true, noColor: "1", term: "xterm", force: &force},
		{name: "dumb terminal", tty: true, term: "dumb"},
		{name: "forced dumb terminal", tty: true, term: "dumb", force: &force, want: true},
		{name: "configured off", tty: true, term: "xterm", configured: &disabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ColorDecision(test.tty, test.noColor, test.term, test.force, test.configured); got != test.want {
				t.Fatalf("ColorDecision() = %t, want %t", got, test.want)
			}
		})
	}
}

func TestEmojiDecisionNeverAllowsOverridesForPlainOutput(t *testing.T) {
	enabled := true
	for _, test := range []struct {
		name    string
		tty     bool
		noColor string
		term    string
		config  *bool
		want    bool
	}{
		{name: "automatic terminal", tty: true, term: "xterm", want: true},
		{name: "pipe", tty: false, term: "xterm", config: &enabled},
		{name: "NO_COLOR", tty: true, noColor: "1", term: "xterm", config: &enabled},
		{name: "dumb terminal", tty: true, term: "dumb", config: &enabled},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := EmojiDecision(test.tty, test.noColor, test.term, test.config); got != test.want {
				t.Fatalf("EmojiDecision() = %t, want %t", got, test.want)
			}
		})
	}
}
