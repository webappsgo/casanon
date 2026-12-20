package tui

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/casanon/src/common/terminal"
)

var ErrPromptCancelled = errors.New("prompt cancelled")

type FormValidator func(string) error

type FormValues map[string]string

// Bool reads a toggle's boolean value from the form submission values.
func (values FormValues) Bool(name string) (bool, bool) {
	value, exists := values[name]
	if !exists || (value != "true" && value != "false") {
		return false, false
	}
	return value == "true", true
}

type FormField struct {
	Name        string
	Label       string
	Help        string
	Placeholder string
	Value       string
	Secret      bool
	Required    bool
	Toggle      bool
	Initial     bool
	OnLabel     string
	OffLabel    string
	MaxLength   int
	Validate    FormValidator
}

type FormSubmitResult struct {
	Message  string
	Complete bool
}

type FormSubmit func(context.Context, FormValues) (FormSubmitResult, error)

type FormMessages struct {
	Required       string
	InvalidField   string
	InvalidForm    string
	SubmitRunning  string
	SubmitComplete string
	Continue       string
	Cancel         string
	Previous       string
	Next           string
	Enabled        string
	Disabled       string
}

type FormOptions struct {
	Title    string
	Intro    string
	Fields   []FormField
	Theme    string
	Colored  bool
	Unicode  *bool
	Messages FormMessages
	Validate func(FormValues) error
	Submit   FormSubmit
}

type FormResult struct {
	Values       FormValues
	ToggleValues map[string]bool
}

type formFieldState struct {
	definition FormField
	input      textinput.Model
	checked    bool
}

type formModel struct {
	ctx       context.Context
	title     string
	intro     string
	fields    []formFieldState
	selected  int
	first     int
	width     int
	height    int
	status    string
	errText   string
	pending   bool
	spinnerOn bool
	spinner   spinner.Model
	styles    Styles
	msg       FormMessages
	validate  func(FormValues) error
	submit    FormSubmit
	unicode   bool
	done      bool
	values    FormValues
	err       error
	resultID  uint64
}

type formSubmitMsg struct {
	id     uint64
	result FormSubmitResult
	err    error
}

type formSpinnerMsg uint64

func DefaultFormMessages() FormMessages {
	return FormMessages{
		Required:       "This field is required.",
		InvalidField:   "Please correct the highlighted field.",
		InvalidForm:    "Please review the form fields.",
		SubmitRunning:  "Submitting...",
		SubmitComplete: "Your settings were accepted.",
		Continue:       "Space: toggle, Enter/Tab: next or submit",
		Cancel:         "Esc: cancel",
		Previous:       "Shift+Tab: previous field",
		Next:           "Tab: next field",
		Enabled:        "Enabled",
		Disabled:       "Disabled",
	}
}

// Prompt displays a responsive full-screen form and returns validated values.
// Escape returns ErrPromptCancelled. Secret fields are masked while editing.
func Prompt(ctx context.Context, options FormOptions) (FormResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(options.Fields) == 0 {
		return FormResult{}, errors.New("prompt requires at least one field")
	}
	messages := mergeFormMessages(options.Messages)
	unicodeEnabled := options.Unicode == nil || *options.Unicode
	if !unicodeEnabled {
		messages = asciiFormMessages(messages)
	}
	fields, err := prepareFormFields(options.Fields, messages.Enabled, messages.Disabled)
	if err != nil {
		return FormResult{}, err
	}
	if options.Title == "" {
		options.Title = "Setup"
	}
	childCtx, cancel := context.WithCancel(ctx)
	size := terminal.GetTerminalSize()
	model := formModel{
		ctx:      childCtx,
		title:    cleanText(options.Title),
		intro:    cleanText(options.Intro),
		fields:   fields,
		width:    max(1, size.Cols),
		height:   max(1, size.Rows),
		spinner:  spinner.New(),
		styles:   CurrentStyles(options.Theme, options.Colored),
		msg:      messages,
		validate: options.Validate,
		submit:   options.Submit,
		unicode:  unicodeEnabled,
	}
	if !model.fields[0].definition.Toggle {
		model.fields[0].input.Focus()
	}
	model.resizeInputs()
	program := tea.NewProgram(model, tea.WithContext(childCtx))
	final, runErr := program.Run()
	cancel()
	if runErr != nil {
		return FormResult{}, fmt.Errorf("run setup form: %w", runErr)
	}
	finished, ok := final.(formModel)
	if !ok {
		return FormResult{}, errors.New("setup form returned an unexpected state")
	}
	if finished.err != nil {
		return FormResult{}, finished.err
	}
	if !finished.done {
		return FormResult{}, ErrPromptCancelled
	}
	return FormResult{Values: finished.values, ToggleValues: finished.toggleValues()}, nil
}

func prepareFormFields(fields []FormField, enabledLabel, disabledLabel string) ([]formFieldState, error) {
	seen := make(map[string]struct{}, len(fields))
	prepared := make([]formFieldState, 0, len(fields))
	for _, field := range fields {
		field.Name = strings.TrimSpace(field.Name)
		field.Label = cleanText(strings.TrimSpace(field.Label))
		field.Help = cleanText(strings.TrimSpace(field.Help))
		field.Placeholder = cleanText(field.Placeholder)
		field.Value = cleanText(field.Value)
		field.OnLabel = cleanText(strings.TrimSpace(field.OnLabel))
		field.OffLabel = cleanText(strings.TrimSpace(field.OffLabel))
		if field.Name == "" || field.Label == "" {
			return nil, errors.New("prompt fields require a name and label")
		}
		if _, exists := seen[field.Name]; exists {
			return nil, fmt.Errorf("prompt field %q is duplicated", field.Name)
		}
		seen[field.Name] = struct{}{}
		state := formFieldState{definition: field, checked: field.Initial}
		if field.Toggle {
			if state.definition.OnLabel == "" {
				state.definition.OnLabel = enabledLabel
			}
			if state.definition.OffLabel == "" {
				state.definition.OffLabel = disabledLabel
			}
		} else {
			state.input = textinput.New()
			state.input.Prompt = "  "
			state.input.Placeholder = field.Placeholder
			state.input.CharLimit = field.MaxLength
			state.input.SetValue(field.Value)
			if field.Secret {
				state.input.EchoMode = textinput.EchoPassword
				state.input.EchoCharacter = '*'
			}
		}
		prepared = append(prepared, state)
	}
	return prepared, nil
}

func mergeFormMessages(messages FormMessages) FormMessages {
	defaults := DefaultFormMessages()
	if messages.Required == "" {
		messages.Required = defaults.Required
	}
	if messages.InvalidField == "" {
		messages.InvalidField = defaults.InvalidField
	}
	if messages.InvalidForm == "" {
		messages.InvalidForm = defaults.InvalidForm
	}
	if messages.SubmitRunning == "" {
		messages.SubmitRunning = defaults.SubmitRunning
	}
	if messages.SubmitComplete == "" {
		messages.SubmitComplete = defaults.SubmitComplete
	}
	if messages.Continue == "" {
		messages.Continue = defaults.Continue
	}
	if messages.Cancel == "" {
		messages.Cancel = defaults.Cancel
	}
	if messages.Previous == "" {
		messages.Previous = defaults.Previous
	}
	if messages.Next == "" {
		messages.Next = defaults.Next
	}
	if messages.Enabled == "" {
		messages.Enabled = defaults.Enabled
	}
	if messages.Disabled == "" {
		messages.Disabled = defaults.Disabled
	}
	return messages
}

func asciiFormMessages(messages FormMessages) FormMessages {
	replacements := strings.NewReplacer("…", "...", "│", "|", "→", "->", "←", "<-", "✓", "[x]", "✗", "[!]")
	messages.Required = replacements.Replace(messages.Required)
	messages.InvalidField = replacements.Replace(messages.InvalidField)
	messages.InvalidForm = replacements.Replace(messages.InvalidForm)
	messages.SubmitRunning = replacements.Replace(messages.SubmitRunning)
	messages.SubmitComplete = replacements.Replace(messages.SubmitComplete)
	messages.Continue = replacements.Replace(messages.Continue)
	messages.Cancel = replacements.Replace(messages.Cancel)
	messages.Previous = replacements.Replace(messages.Previous)
	messages.Next = replacements.Replace(messages.Next)
	messages.Enabled = replacements.Replace(messages.Enabled)
	messages.Disabled = replacements.Replace(messages.Disabled)
	return messages
}

func (m formModel) Init() tea.Cmd { return nil }

func (m formModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = max(1, msg.Width), max(1, msg.Height)
		m.resizeInputs()
		m.ensureFocusedVisible()
		return m, nil
	case formSpinnerMsg:
		if uint64(msg) == m.resultID && m.pending {
			m.spinnerOn = true
			return m, m.spinner.Tick
		}
		return m, nil
	case formSubmitMsg:
		if msg.id != m.resultID {
			return m, nil
		}
		m.pending, m.spinnerOn = false, false
		if msg.err != nil {
			m.errText = cleanText(msg.err.Error())
			return m, nil
		}
		m.errText = ""
		m.status = cleanText(msg.result.Message)
		if msg.result.Complete {
			if m.status == "" {
				m.status = m.msg.SubmitComplete
			}
			m.done, m.values = true, m.formValues()
			return m, tea.Quit
		}
		return m, nil
	case spinner.TickMsg:
		if m.spinnerOn {
			var command tea.Cmd
			m.spinner, command = m.spinner.Update(msg)
			return m, command
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.updateFormKey(msg)
	default:
		if !m.pending && m.selected >= 0 && m.selected < len(m.fields) {
			if m.fields[m.selected].definition.Toggle {
				return m, nil
			}
			var command tea.Cmd
			m.fields[m.selected].input, command = m.fields[m.selected].input.Update(message)
			m.status, m.errText = "", ""
			return m, command
		}
		return m, nil
	}
}

func (m formModel) updateFormKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "esc":
		return m, tea.Quit
	case "tab", "enter", "down", "right":
		if m.pending {
			return m, nil
		}
		if msg.String() == "enter" && m.fields[m.selected].definition.Toggle {
			m.toggleSelected()
			if m.selected < len(m.fields)-1 {
				m.focus(m.selected + 1)
				return m, nil
			}
			return m, m.submitForm()
		}
		if !m.validateCurrent() {
			return m, nil
		}
		if m.selected < len(m.fields)-1 {
			m.focus(m.selected + 1)
			return m, nil
		}
		return m, m.submitForm()
	case "shift+tab", "up", "left":
		if m.pending {
			return m, nil
		}
		if m.selected > 0 {
			m.focus(m.selected - 1)
		}
		return m, nil
	}
	if m.pending {
		return m, nil
	}
	if m.fields[m.selected].definition.Toggle && msg.Code == ' ' {
		m.toggleSelected()
		return m, nil
	}
	if m.fields[m.selected].definition.Toggle {
		return m, nil
	}
	var command tea.Cmd
	m.fields[m.selected].input, command = m.fields[m.selected].input.Update(msg)
	m.status, m.errText = "", ""
	return m, command
}

func (m *formModel) focus(index int) {
	if index < 0 || index >= len(m.fields) {
		return
	}
	if !m.fields[m.selected].definition.Toggle {
		m.fields[m.selected].input.Blur()
	}
	m.selected = index
	if !m.fields[m.selected].definition.Toggle {
		m.fields[m.selected].input.Focus()
	}
	m.ensureFocusedVisible()
	m.status, m.errText = "", ""
}

func (m *formModel) validateCurrent() bool {
	field := m.fields[m.selected].definition
	if field.Toggle {
		return true
	}
	value := strings.TrimSpace(m.fields[m.selected].input.Value())
	if field.Required && value == "" {
		m.errText = field.Label + ": " + m.msg.Required
		m.status = ""
		return false
	}
	if field.Validate != nil {
		if err := field.Validate(value); err != nil {
			message := cleanText(err.Error())
			if message == "" {
				message = m.msg.InvalidField
			}
			m.errText = field.Label + ": " + message
			m.status = ""
			return false
		}
	}
	return true
}

func (m *formModel) submitForm() tea.Cmd {
	for index := range m.fields {
		m.focus(index)
		if !m.validateCurrent() {
			m.ensureFocusedVisible()
			return nil
		}
	}
	values := m.formValues()
	if m.validate != nil {
		if err := m.validate(values); err != nil {
			m.errText = cleanText(err.Error())
			if m.errText == "" {
				m.errText = m.msg.InvalidForm
			}
			m.status = ""
			return nil
		}
	}
	if m.submit == nil {
		m.done, m.values = true, values
		return tea.Quit
	}
	m.pending, m.spinnerOn = true, false
	m.errText, m.status = "", ""
	m.resultID++
	id, callback, ctx := m.resultID, m.submit, m.ctx
	return tea.Batch(
		func() tea.Msg {
			result, err := callback(ctx, values)
			return formSubmitMsg{id: id, result: result, err: err}
		},
		tea.Tick(300*time.Millisecond, func(time.Time) tea.Msg { return formSpinnerMsg(id) }),
	)
}

func (m formModel) formValues() FormValues {
	values := make(FormValues, len(m.fields))
	for _, field := range m.fields {
		if field.definition.Toggle {
			values[field.definition.Name] = fmt.Sprintf("%t", field.checked)
		} else {
			values[field.definition.Name] = field.input.Value()
		}
	}
	return values
}

func (m formModel) toggleValues() map[string]bool {
	values := make(map[string]bool)
	for _, field := range m.fields {
		if field.definition.Toggle {
			values[field.definition.Name] = field.checked
		}
	}
	return values
}

func (m *formModel) toggleSelected() {
	if m.selected < 0 || m.selected >= len(m.fields) || !m.fields[m.selected].definition.Toggle {
		return
	}
	m.fields[m.selected].checked = !m.fields[m.selected].checked
	m.status, m.errText = "", ""
}

func (m *formModel) resizeInputs() {
	width := m.width - 4
	if width < 1 {
		width = 1
	}
	for index := range m.fields {
		if !m.fields[index].definition.Toggle {
			m.fields[index].input.SetWidth(width)
		}
	}
}

func (m *formModel) visibleFieldCount() int {
	available := m.height - 7
	if m.width < 40 || m.height < 10 {
		available = 1
	}
	if available < 1 {
		return 1
	}
	return available / 3
}

func (m *formModel) ensureFocusedVisible() {
	count := m.visibleFieldCount()
	if m.selected < m.first {
		m.first = m.selected
	}
	if m.selected >= m.first+count {
		m.first = m.selected - count + 1
	}
	if m.first < 0 {
		m.first = 0
	}
}

func (m formModel) View() tea.View {
	width := max(1, m.width)
	if m.width < 40 || m.height < 10 {
		return m.microView(width)
	}
	var output strings.Builder
	output.WriteString(m.styles.Title.Render(truncateWidth(m.title, width)))
	output.WriteByte('\n')
	if m.intro != "" {
		output.WriteString(wrapText(m.intro, width))
		output.WriteByte('\n')
	}
	start, end := m.visibleRange()
	for index := start; index < end; index++ {
		field := m.fields[index]
		if field.definition.Toggle {
			output.WriteString(m.stylesForField(index).Render(m.toggleLabel(field, width)))
			output.WriteByte('\n')
			continue
		}
		marker := "  "
		style := m.styles.Primary
		if index == m.selected {
			marker, style = "> ", m.styles.Selected
		}
		label := marker + field.definition.Label
		if field.definition.Required {
			label += " *"
		}
		output.WriteString(style.Render(truncateWidth(label, width)))
		output.WriteByte('\n')
		output.WriteString(field.input.View())
		output.WriteByte('\n')
		if field.definition.Help != "" && width >= 50 && m.height >= 20 {
			output.WriteString(m.styles.Muted.Render(truncateWidth("  "+field.definition.Help, width)))
			output.WriteByte('\n')
		}
	}
	if m.pending {
		if m.spinnerOn {
			output.WriteString(m.spinnerFrame() + " ")
		}
		output.WriteString(m.msg.SubmitRunning)
		output.WriteByte('\n')
	} else if m.errText != "" {
		output.WriteString(m.styles.Error.Render(wrapText(m.errText, width)))
		output.WriteByte('\n')
	} else if m.status != "" {
		output.WriteString(m.styles.Success.Render(wrapText(m.status, width)))
		output.WriteByte('\n')
	}
	output.WriteString(m.styles.Muted.Render(truncateWidth(m.msg.Continue+"   "+m.msg.Cancel, width)))
	content := truncateLines(output.String(), m.height, width)
	if !m.unicode {
		content = strings.ReplaceAll(content, "…", "...")
	}
	view := tea.NewView(content)
	view.AltScreen = true
	return view
}

func (m formModel) microView(width int) tea.View {
	field := m.fields[m.selected]
	var output strings.Builder
	if field.definition.Toggle {
		output.WriteString(m.stylesForField(m.selected).Render(m.toggleLabel(field, width)))
		if m.height >= 2 {
			output.WriteByte('\n')
			output.WriteString(m.styles.Muted.Render(fmt.Sprintf("%d/%d", m.selected+1, len(m.fields))))
		}
		if m.height >= 3 {
			output.WriteByte('\n')
			if m.pending {
				if m.spinnerOn {
					output.WriteString(m.spinnerFrame() + " ")
				}
				output.WriteString(m.msg.SubmitRunning)
			} else if m.errText != "" {
				output.WriteString(m.styles.Error.Render(truncateWidth(m.errText, width)))
			} else {
				if m.status != "" {
					output.WriteString(m.styles.Success.Render(truncateWidth(m.status, width)))
				} else {
					output.WriteString(m.styles.Muted.Render(fmt.Sprintf("%d/%d", m.selected+1, len(m.fields))))
				}
			}
		}
		return m.formView(output.String(), width)
	}
	if m.height == 1 {
		output.WriteString(truncateWidth(field.definition.Label+": "+field.input.View(), width))
	} else {
		output.WriteString(truncateWidth(field.definition.Label, width))
		output.WriteByte('\n')
		output.WriteString(truncateWidth(field.input.View(), width))
		if m.height >= 3 {
			output.WriteByte('\n')
			if m.errText != "" {
				output.WriteString(m.styles.Error.Render(truncateWidth(m.errText, width)))
			} else if m.status != "" {
				output.WriteString(m.styles.Success.Render(truncateWidth(m.status, width)))
			} else {
				output.WriteString(m.styles.Muted.Render(fmt.Sprintf("%d/%d", m.selected+1, len(m.fields))))
			}
		}
		if m.height >= 4 {
			output.WriteByte('\n')
			output.WriteString(m.styles.Muted.Render(truncateWidth(m.msg.Continue+"  "+m.msg.Cancel, width)))
		}
	}
	return m.formView(output.String(), width)
}

func (m formModel) stylesForField(index int) lipgloss.Style {
	if index == m.selected {
		return m.styles.Selected
	}
	return m.styles.Primary
}

func (m formModel) toggleLabel(field formFieldState, width int) string {
	marker, state := "[ ]", field.definition.OffLabel
	if !m.unicode {
		state = strings.NewReplacer("✓", "[x]", "✗", "[!]").Replace(state)
	}
	if field.checked {
		state = field.definition.OnLabel
		if m.unicode {
			marker = "[✓]"
		} else {
			marker = "[x]"
		}
	}
	prefix := "  "
	if field.definition.Name == m.fields[m.selected].definition.Name {
		prefix = "> "
	}
	return truncateWidth(prefix+marker+" "+field.definition.Label+" ("+state+")", width)
}

func (m formModel) formView(content string, width int) tea.View {
	content = truncateLines(content, m.height, width)
	if !m.unicode {
		content = strings.ReplaceAll(content, "…", "...")
	}
	view := tea.NewView(content)
	view.AltScreen = true
	return view
}

func (m formModel) visibleRange() (int, int) {
	count := m.visibleFieldCount()
	start := m.first
	end := min(len(m.fields), start+count)
	return start, end
}

func (m formModel) spinnerFrame() string {
	if m.unicode {
		return m.spinner.View()
	}
	return "-"
}
