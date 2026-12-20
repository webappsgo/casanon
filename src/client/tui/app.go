package tui

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/webappsgo/casanon/src/common/terminal"
)

type Entry struct {
	ID          string
	Title       string
	Description string
}

type View struct {
	Title   string
	Entries []Entry
}

type ActionResult struct {
	Message string
	View    *View
}

type Action func(context.Context, Entry) (ActionResult, error)

type Messages struct {
	SearchPlaceholder string
	Empty             string
	NoMatches         string
	HelpTitle         string
	HelpNavigation    string
	HelpSearch        string
	HelpSelect        string
	HelpClose         string
	HelpQuit          string
	ActionRunning     string
	ActionCompleted   string
	SearchLabel       string
	HelpLabel         string
	QuitLabel         string
	SelectLabel       string
	BackLabel         string
	AtRoot            string
}

type Options struct {
	Title    string
	Theme    string
	Colored  bool
	Mouse    *bool
	Unicode  *bool
	Entries  []Entry
	Messages Messages
	OnSelect Action
}

func DefaultMessages() Messages {
	return Messages{
		SearchPlaceholder: "Filter actions",
		Empty:             "No actions are available.",
		NoMatches:         "No actions match this filter.",
		HelpTitle:         "Keyboard help",
		HelpNavigation:    "Move through actions with ↑/↓ or j/k. Use Home/End or g/G to jump.",
		HelpSearch:        "Press / to filter actions by title or description.",
		HelpSelect:        "Press Enter or l to run the selected action.",
		HelpClose:         "Press Esc to close help or leave search.",
		HelpQuit:          "Press q or Ctrl+C to quit.",
		ActionRunning:     "Working…",
		ActionCompleted:   "Action completed.",
		SearchLabel:       "Search",
		HelpLabel:         "Help",
		QuitLabel:         "Quit",
		SelectLabel:       "Open",
		BackLabel:         "Back",
		AtRoot:            "You are at the main menu.",
	}
}

type model struct {
	ctx          context.Context
	title        string
	entries      []Entry
	stack        []screenState
	filtered     []int
	selected     int
	scrollOffset int
	width        int
	height       int
	searching    bool
	showHelp     bool
	filter       textinput.Model
	spinner      spinner.Model
	spinnerOn    bool
	pending      bool
	actionID     uint64
	action       Action
	status       string
	errorMessage string
	styles       Styles
	messages     Messages
	mouseEnabled bool
	unicode      bool
}

type actionResultMsg struct {
	id     uint64
	result ActionResult
	err    error
}

type screenState struct {
	title        string
	entries      []Entry
	selected     int
	scrollOffset int
	filterValue  string
}

type showSpinnerMsg uint64

func Run(ctx context.Context, options Options) error {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, err := normalizeEntries(options.Entries)
	if err != nil {
		return err
	}
	if options.Title == "" {
		options.Title = "Casanon"
	}
	mouseEnabled := true
	if options.Mouse != nil {
		mouseEnabled = *options.Mouse
	}
	unicodeEnabled := true
	if options.Unicode != nil {
		unicodeEnabled = *options.Unicode
	}
	messages := mergeMessages(options.Messages)
	if !unicodeEnabled {
		messages = asciiMessages(messages)
	}
	input := textinput.New()
	input.Prompt = "/ "
	input.Placeholder = messages.SearchPlaceholder
	input.CharLimit = 160
	spinnerModel := spinner.New()
	spinnerModel.Spinner = spinner.Dot
	size := terminal.GetTerminalSize()
	width, height := size.Cols, size.Rows
	inputWidth := width - 2
	if inputWidth < 1 {
		inputWidth = 1
	}
	input.SetWidth(inputWidth)
	m := model{
		ctx:          ctx,
		title:        cleanText(options.Title),
		entries:      entries,
		width:        width,
		height:       height,
		filter:       input,
		spinner:      spinnerModel,
		action:       options.OnSelect,
		styles:       CurrentStyles(options.Theme, options.Colored),
		messages:     messages,
		mouseEnabled: mouseEnabled,
		unicode:      unicodeEnabled,
	}
	m.rebuildFilter()
	program := tea.NewProgram(m, tea.WithContext(ctx))
	_, err = program.Run()
	if err != nil {
		return fmt.Errorf("run client interface: %w", err)
	}
	return nil
}

func normalizeEntries(entries []Entry) ([]Entry, error) {
	seen := make(map[string]struct{}, len(entries))
	result := make([]Entry, 0, len(entries))
	for _, entry := range entries {
		entry.ID = strings.TrimSpace(entry.ID)
		entry.Title = cleanText(strings.TrimSpace(entry.Title))
		entry.Description = cleanText(strings.TrimSpace(entry.Description))
		if entry.ID == "" || entry.Title == "" {
			return nil, errors.New("TUI entries require an ID and title")
		}
		if _, exists := seen[entry.ID]; exists {
			return nil, fmt.Errorf("TUI entry ID %q is duplicated", entry.ID)
		}
		seen[entry.ID] = struct{}{}
		result = append(result, entry)
	}
	return result, nil
}

func mergeMessages(messages Messages) Messages {
	defaults := DefaultMessages()
	if messages.SearchPlaceholder == "" {
		messages.SearchPlaceholder = defaults.SearchPlaceholder
	}
	if messages.Empty == "" {
		messages.Empty = defaults.Empty
	}
	if messages.NoMatches == "" {
		messages.NoMatches = defaults.NoMatches
	}
	if messages.HelpTitle == "" {
		messages.HelpTitle = defaults.HelpTitle
	}
	if messages.HelpNavigation == "" {
		messages.HelpNavigation = defaults.HelpNavigation
	}
	if messages.HelpSearch == "" {
		messages.HelpSearch = defaults.HelpSearch
	}
	if messages.HelpSelect == "" {
		messages.HelpSelect = defaults.HelpSelect
	}
	if messages.HelpClose == "" {
		messages.HelpClose = defaults.HelpClose
	}
	if messages.HelpQuit == "" {
		messages.HelpQuit = defaults.HelpQuit
	}
	if messages.ActionRunning == "" {
		messages.ActionRunning = defaults.ActionRunning
	}
	if messages.ActionCompleted == "" {
		messages.ActionCompleted = defaults.ActionCompleted
	}
	if messages.SearchLabel == "" {
		messages.SearchLabel = defaults.SearchLabel
	}
	if messages.HelpLabel == "" {
		messages.HelpLabel = defaults.HelpLabel
	}
	if messages.QuitLabel == "" {
		messages.QuitLabel = defaults.QuitLabel
	}
	if messages.SelectLabel == "" {
		messages.SelectLabel = defaults.SelectLabel
	}
	if messages.BackLabel == "" {
		messages.BackLabel = defaults.BackLabel
	}
	if messages.AtRoot == "" {
		messages.AtRoot = defaults.AtRoot
	}
	return messages
}

func asciiMessages(messages Messages) Messages {
	replacements := strings.NewReplacer("↑", "up", "↓", "down", "…", "...", "│", "|", "↵", "Enter")
	messages.SearchPlaceholder = replacements.Replace(messages.SearchPlaceholder)
	messages.Empty = replacements.Replace(messages.Empty)
	messages.NoMatches = replacements.Replace(messages.NoMatches)
	messages.HelpTitle = replacements.Replace(messages.HelpTitle)
	messages.HelpNavigation = replacements.Replace(messages.HelpNavigation)
	messages.HelpSearch = replacements.Replace(messages.HelpSearch)
	messages.HelpSelect = replacements.Replace(messages.HelpSelect)
	messages.HelpClose = replacements.Replace(messages.HelpClose)
	messages.HelpQuit = replacements.Replace(messages.HelpQuit)
	messages.ActionRunning = replacements.Replace(messages.ActionRunning)
	messages.ActionCompleted = replacements.Replace(messages.ActionCompleted)
	messages.SearchLabel = replacements.Replace(messages.SearchLabel)
	messages.HelpLabel = replacements.Replace(messages.HelpLabel)
	messages.QuitLabel = replacements.Replace(messages.QuitLabel)
	messages.SelectLabel = replacements.Replace(messages.SelectLabel)
	messages.BackLabel = replacements.Replace(messages.BackLabel)
	messages.AtRoot = replacements.Replace(messages.AtRoot)
	return messages
}

func (m model) Init() tea.Cmd {
	return nil
}

func (m model) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := message.(type) {
	case tea.MouseWheelMsg:
		if m.mouseEnabled && !m.searching && !m.showHelp {
			switch msg.Button {
			case tea.MouseWheelUp:
				m.move(-1)
			case tea.MouseWheelDown:
				m.move(1)
			}
		}
		return m, nil
	case tea.MouseClickMsg:
		if m.mouseEnabled && !m.searching && !m.showHelp && msg.Button == tea.MouseLeft {
			if index, ok := m.entryAtRow(msg.Y); ok {
				m.selected = index
				m.ensureVisible()
				if m.pending {
					return m, nil
				}
				return m, m.selectEntry()
			}
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		if m.width < 1 {
			m.width = 1
		}
		if m.height < 1 {
			m.height = 1
		}
		filterWidth := m.width - 2
		if filterWidth < 1 {
			filterWidth = 1
		}
		m.filter.SetWidth(filterWidth)
		m.ensureVisible()
		return m, nil
	case showSpinnerMsg:
		if uint64(msg) == m.actionID && m.pending {
			m.spinnerOn = true
			return m, m.spinner.Tick
		}
		return m, nil
	case actionResultMsg:
		if msg.id != m.actionID {
			return m, nil
		}
		m.pending = false
		m.spinnerOn = false
		if msg.err != nil {
			m.errorMessage = cleanText(msg.err.Error())
			m.status = ""
		} else {
			m.errorMessage = ""
			m.status = cleanText(msg.result.Message)
			if m.status == "" {
				m.status = m.messages.ActionCompleted
			}
			if msg.result.View != nil {
				entries, err := normalizeEntries(msg.result.View.Entries)
				if err != nil || strings.TrimSpace(msg.result.View.Title) == "" {
					m.status = ""
					if err != nil {
						m.errorMessage = cleanText(err.Error())
					} else {
						m.errorMessage = "A nested view requires a title."
					}
				} else {
					m.stack = append(m.stack, screenState{title: m.title, entries: m.entries, selected: m.selected, scrollOffset: m.scrollOffset, filterValue: m.filter.Value()})
					m.title = cleanText(strings.TrimSpace(msg.result.View.Title))
					m.entries = entries
					m.selected, m.scrollOffset = 0, 0
					m.filter.SetValue("")
					m.searching = false
					m.rebuildFilter()
					m.status = ""
				}
			}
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
		if m.searching {
			return m.updateSearch(msg)
		}
		return m.updateKey(msg)
	default:
		return m, nil
	}
}

func (m model) updateSearch(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "esc":
		m.searching = false
		m.filter.Blur()
		m.filter.SetValue("")
		m.rebuildFilter()
		return m, nil
	case "enter":
		m.searching = false
		m.filter.Blur()
		m.rebuildFilter()
		return m, nil
	case "ctrl+c":
		return m, tea.Quit
	}
	var command tea.Cmd
	m.filter, command = m.filter.Update(msg)
	m.rebuildFilter()
	return m, command
}

func (m model) updateKey(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	if key == "ctrl+c" || key == "q" {
		return m, tea.Quit
	}
	if m.showHelp {
		if key == "?" || key == "esc" || key == "enter" {
			m.showHelp = false
		}
		return m, nil
	}
	if key == "esc" {
		if len(m.stack) > 0 {
			m.goBack()
			return m, nil
		}
		return m, tea.Quit
	}
	switch key {
	case "?":
		m.showHelp = true
	case "/":
		m.searching = true
		m.filter.Focus()
		return m, textinput.Blink
	case "up", "k":
		m.move(-1)
	case "down", "j":
		m.move(1)
	case "home", "g":
		m.selected = 0
		m.scrollOffset = 0
	case "end", "G":
		m.selected = len(m.filtered) - 1
		m.ensureVisible()
	case "pgup":
		m.move(-m.pageSize())
	case "pgdown":
		m.move(m.pageSize())
	case "enter", "right", "l":
		return m, m.selectEntry()
	case "left", "h":
		m.goBack()
	}
	return m, nil
}

func (m *model) rebuildFilter() {
	query := strings.ToLower(strings.TrimSpace(m.filter.Value()))
	previous := ""
	if m.selected >= 0 && m.selected < len(m.filtered) {
		previous = m.entries[m.filtered[m.selected]].ID
	}
	m.filtered = m.filtered[:0]
	m.selected = 0
	for index, entry := range m.entries {
		if query == "" || strings.Contains(strings.ToLower(entry.Title+" "+entry.Description), query) {
			m.filtered = append(m.filtered, index)
			if entry.ID == previous {
				m.selected = len(m.filtered) - 1
			}
		}
	}
	m.ensureVisible()
}

func (m *model) move(delta int) {
	if len(m.filtered) == 0 {
		return
	}
	m.selected += delta
	if m.selected < 0 {
		m.selected = 0
	}
	if m.selected >= len(m.filtered) {
		m.selected = len(m.filtered) - 1
	}
	m.status = ""
	m.errorMessage = ""
	m.ensureVisible()
}

func (m *model) ensureVisible() {
	visible := m.visibleRows()
	if visible < 1 {
		visible = 1
	}
	if m.selected < m.scrollOffset {
		m.scrollOffset = m.selected
	}
	if m.selected >= m.scrollOffset+visible {
		m.scrollOffset = m.selected - visible + 1
	}
	if m.scrollOffset < 0 {
		m.scrollOffset = 0
	}
}

func (m model) visibleRows() int {
	rows := m.height - 5
	if m.width >= 60 {
		rows /= 2
	}
	if rows < 1 {
		return 1
	}
	return rows
}

func (m model) pageSize() int {
	rows := m.visibleRows() - 1
	if rows < 1 {
		return 1
	}
	return rows
}

func (m *model) selectEntry() tea.Cmd {
	if m.pending || len(m.filtered) == 0 || m.selected < 0 || m.selected >= len(m.filtered) {
		return nil
	}
	entry := m.entries[m.filtered[m.selected]]
	m.status = ""
	m.errorMessage = ""
	if m.action == nil {
		m.status = entry.Title
		return nil
	}
	m.pending = true
	m.spinnerOn = false
	m.actionID++
	id := m.actionID
	ctx := m.ctx
	action := m.action
	return tea.Batch(
		func() tea.Msg {
			result, err := action(ctx, entry)
			return actionResultMsg{id: id, result: result, err: err}
		},
		tea.Tick(300*time.Millisecond, func(time.Time) tea.Msg { return showSpinnerMsg(id) }),
	)
}

func (m *model) goBack() {
	if len(m.stack) == 0 {
		m.status = m.messages.AtRoot
		m.errorMessage = ""
		return
	}
	last := len(m.stack) - 1
	previous := m.stack[last]
	m.stack = m.stack[:last]
	m.title = previous.title
	m.entries = previous.entries
	m.selected = previous.selected
	m.scrollOffset = previous.scrollOffset
	m.filter.SetValue(previous.filterValue)
	m.searching = false
	m.status = ""
	m.errorMessage = ""
	m.rebuildFilter()
}

func (m model) View() tea.View {
	width := m.width
	if width < 1 {
		width = 1
	}
	var output strings.Builder
	output.WriteString(m.styles.Title.Render(truncateWidth(m.title, width)))
	output.WriteByte('\n')
	if m.width < 40 || m.height < 10 {
		output.WriteString(m.renderCompact(width))
		return m.teaView(truncateLines(m.asciiIfNeeded(output.String()), m.height, width))
	}
	if m.searching {
		output.WriteString(m.filter.View())
		output.WriteByte('\n')
	} else if m.filter.Value() != "" {
		output.WriteString(m.styles.Muted.Render(m.messages.SearchLabel + ": " + truncateWidth(m.filter.Value(), width-10)))
		output.WriteByte('\n')
	}
	if m.showHelp {
		output.WriteString(m.styles.Primary.Render(m.messages.HelpTitle))
		output.WriteByte('\n')
		for _, line := range []string{m.messages.HelpNavigation, m.messages.HelpSearch, m.messages.HelpSelect, m.messages.HelpClose, m.messages.HelpQuit} {
			output.WriteString(wrapText(line, width))
			output.WriteByte('\n')
		}
	} else if len(m.entries) == 0 {
		output.WriteString(m.styles.Muted.Render(truncateWidth(m.messages.Empty, width)))
		output.WriteByte('\n')
	} else if len(m.filtered) == 0 {
		output.WriteString(m.styles.Muted.Render(truncateWidth(m.messages.NoMatches, width)))
		output.WriteByte('\n')
	} else {
		output.WriteString(m.renderEntries(width))
	}
	if m.pending {
		if m.spinnerOn {
			output.WriteString(m.spinnerFrame() + " ")
		}
		output.WriteString(m.styles.Muted.Render(m.messages.ActionRunning))
		output.WriteByte('\n')
	} else if m.errorMessage != "" {
		output.WriteString(m.styles.Error.Render(wrapText(m.errorMessage, width)))
		output.WriteByte('\n')
	} else if m.status != "" {
		output.WriteString(m.styles.Success.Render(wrapText(m.status, width)))
		output.WriteByte('\n')
	}
	output.WriteString(m.styles.Muted.Render(truncateWidth(m.helpLine(width), width)))
	return m.teaView(truncateLines(m.asciiIfNeeded(output.String()), m.height, width))
}

func (m model) asciiIfNeeded(value string) string {
	if !m.unicode {
		return strings.ReplaceAll(value, "…", "...")
	}
	return value
}

func (m model) teaView(content string) tea.View {
	view := tea.NewView(content)
	view.AltScreen = true
	if m.mouseEnabled {
		view.MouseMode = tea.MouseModeCellMotion
	}
	return view
}

func (m model) entryAtRow(row int) (int, bool) {
	firstRow := 1
	if m.searching || m.filter.Value() != "" {
		firstRow++
	}
	if row < firstRow {
		return 0, false
	}
	stride := 1
	if m.width >= 60 {
		for position := m.scrollOffset; position < len(m.filtered); position++ {
			if m.entries[m.filtered[position]].Description != "" {
				stride = 2
			}
			if row < firstRow+stride {
				return position, true
			}
			firstRow += stride
			stride = 1
		}
		return 0, false
	}
	index := m.scrollOffset + row - firstRow
	return index, index >= m.scrollOffset && index < len(m.filtered)
}

func (m model) renderEntries(width int) string {
	var output strings.Builder
	end := m.scrollOffset + m.visibleRows()
	if end > len(m.filtered) {
		end = len(m.filtered)
	}
	for position := m.scrollOffset; position < end; position++ {
		entry := m.entries[m.filtered[position]]
		prefix := "  "
		style := m.styles.Primary
		if position == m.selected {
			prefix = "> "
			style = m.styles.Selected
		}
		output.WriteString(style.Render(truncateWidth(prefix+entry.Title, width)))
		output.WriteByte('\n')
		if width >= 60 && entry.Description != "" {
			output.WriteString(m.styles.Muted.Render(truncateWidth("   "+entry.Description, width)))
			output.WriteByte('\n')
		}
	}
	return output.String()
}

func (m model) renderCompact(width int) string {
	var output strings.Builder
	if m.searching {
		output.WriteString(truncateWidth(m.filter.View(), width))
	} else if m.showHelp {
		output.WriteString(m.styles.Primary.Render(truncateWidth(m.messages.HelpTitle, width)))
		for _, line := range []string{m.messages.HelpNavigation, m.messages.HelpSearch, m.messages.HelpSelect, m.messages.HelpClose, m.messages.HelpQuit} {
			output.WriteByte('\n')
			output.WriteString(m.styles.Muted.Render(truncateWidth(line, width)))
		}
	} else if len(m.entries) == 0 {
		output.WriteString(m.styles.Muted.Render(truncateWidth(m.messages.Empty, width)))
	} else if len(m.filtered) == 0 {
		output.WriteString(m.styles.Muted.Render(truncateWidth(m.messages.NoMatches, width)))
	} else {
		entry := m.entries[m.filtered[m.selected]]
		output.WriteString(m.styles.Selected.Render(truncateWidth(entry.Title, width)))
		output.WriteByte('\n')
		output.WriteString(m.styles.Muted.Render(fmt.Sprintf("%d/%d", m.selected+1, len(m.filtered))))
	}
	if m.errorMessage != "" {
		output.WriteByte('\n')
		output.WriteString(m.styles.Error.Render(truncateWidth(m.errorMessage, width)))
	} else if m.status != "" {
		output.WriteByte('\n')
		output.WriteString(m.styles.Success.Render(truncateWidth(m.status, width)))
	} else if m.pending {
		output.WriteByte('\n')
		if m.spinnerOn {
			output.WriteString(m.spinnerFrame() + " ")
		}
		output.WriteString(m.styles.Muted.Render(truncateWidth(m.messages.ActionRunning, width)))
	}
	if !m.searching && !m.showHelp {
		output.WriteByte('\n')
		output.WriteString(m.styles.Muted.Render(truncateWidth("? help  / filter  q quit", width)))
	}
	return output.String()
}

func (m model) helpLine(width int) string {
	up, down := "↑", "↓"
	enter := "↵"
	if !m.unicode {
		up, down, enter = "k", "j", "Enter"
	}
	if width < 60 {
		return up + "/" + down + " j/k " + m.messages.SelectLabel + " " + enter + "  " + m.messages.HelpLabel + " ?  " + m.messages.QuitLabel + " q"
	}
	return up + "/" + down + " or j/k: navigate   /: " + m.messages.SearchLabel + "   Enter: " + m.messages.SelectLabel + "   ?: " + m.messages.HelpLabel + "   q: " + m.messages.QuitLabel
}

func (m model) spinnerFrame() string {
	if m.unicode {
		return m.spinner.View()
	}
	return "-"
}

func truncateWidth(value string, width int) string {
	value = cleanText(value)
	if width < 1 {
		return ""
	}
	if lipgloss.Width(value) <= width {
		return value
	}
	runes := []rune(value)
	for len(runes) > 0 && lipgloss.Width(string(runes))+1 > width {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + "…"
}

func wrapText(value string, width int) string {
	value = cleanText(value)
	if width < 1 {
		return ""
	}
	words := strings.Fields(value)
	var lines []string
	var line strings.Builder
	for _, word := range words {
		if line.Len() > 0 && lipgloss.Width(line.String()+" "+word) > width {
			lines = append(lines, line.String())
			line.Reset()
		}
		if line.Len() > 0 {
			line.WriteByte(' ')
		}
		line.WriteString(truncateWidth(word, width))
	}
	if line.Len() > 0 {
		lines = append(lines, line.String())
	}
	return strings.Join(lines, "\n")
}

func truncateLines(value string, height, width int) string {
	if height < 1 {
		return ""
	}
	lines := strings.Split(strings.TrimSuffix(value, "\n"), "\n")
	if len(lines) > height {
		lines = lines[:height]
		if height > 0 {
			lines[height-1] = truncateWidth("…", width)
		}
	}
	for index := range lines {
		if lipgloss.Width(lines[index]) > width {
			lines[index] = "…"
		}
	}
	return strings.Join(lines, "\n")
}

func cleanText(value string) string {
	value = terminalControlSequence.ReplaceAllString(value, "")
	return strings.Map(func(character rune) rune {
		if unicode.IsControl(character) && character != '\t' {
			return -1
		}
		return character
	}, value)
}

var terminalControlSequence = regexp.MustCompile(`\x1b\[[0-?]*[ -/]*[@-~]`)
