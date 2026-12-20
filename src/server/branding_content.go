package server

import (
	"bytes"
	stdhtml "html"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/microcosm-cc/bluemonday"
	"github.com/webappsgo/casanon/src/common/i18n"
	xhtml "golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

const maxOperatorPageBody = 256 << 10

type publicOperatorContent struct {
	Title    string `json:"title"`
	Markdown string `json:"markdown,omitempty"`
	HTML     string `json:"html,omitempty"`
	Text     string `json:"text,omitempty"`
}

type publicPrivacyContent struct {
	Extension string `json:"extension"`
}

func (s *Server) operatorAboutAPI(w http.ResponseWriter, r *http.Request) {
	s.writePublicOperatorContent(w, r, "about", AboutPage(s.options.Version, humanBuildDate(s.options.BuildDate)))
}

func (s *Server) operatorTermsAPI(w http.ResponseWriter, r *http.Request) {
	s.writePublicOperatorContent(w, r, "terms", TermsPage(s.options.Version, humanBuildDate(s.options.BuildDate)))
}

func (s *Server) writePublicOperatorContent(w http.ResponseWriter, r *http.Request, name string, page PublicPage) {
	body, format, ok := s.operatorSource(r, name)
	if !ok {
		body = publicPageMarkdown(page)
		format = "md"
	}
	content := publicOperatorContent{Title: page.Title}
	switch format {
	case "html":
		content.HTML = body
	case "txt":
		content.Text = body
	default:
		content.Markdown = body
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeJSON(w, http.StatusOK, apiEnvelope[publicOperatorContent]{OK: true, Data: content})
}

func publicPageMarkdown(page PublicPage) string {
	var body strings.Builder
	if page.Lead != "" {
		body.WriteString(page.Lead + "\n\n")
	}
	for _, section := range page.Sections {
		if section.Title != "" {
			body.WriteString("## " + section.Title + "\n\n")
		}
		for _, paragraph := range section.Paragraphs {
			body.WriteString(paragraph + "\n\n")
		}
		for _, item := range section.Items {
			if item.Title != "" {
				body.WriteString("- **" + item.Title + "**")
				if item.Description != "" {
					body.WriteString(": " + item.Description)
				}
				body.WriteByte('\n')
			} else if item.Description != "" {
				body.WriteString("- " + item.Description + "\n")
			}
		}
		if len(section.Items) > 0 {
			body.WriteByte('\n')
		}
	}
	return strings.TrimSpace(body.String())
}

func (s *Server) operatorPrivacyAPI(w http.ResponseWriter, r *http.Request) {
	content := publicPrivacyContent{Extension: string(s.operatorHTML(r, "privacy"))}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	writeJSON(w, http.StatusOK, apiEnvelope[publicPrivacyContent]{OK: true, Data: content})
}

func (s *Server) operatorSource(r *http.Request, name string) (string, string, bool) {
	if r == nil || !validOperatorContentName(name) {
		return "", "", false
	}
	key := "branding.content." + name
	s.settingsMu.RLock()
	settings := s.options.ServerSettings
	rawBody := settings[key+".body"]
	rawFormat := settings[key+".format"]
	language := preferredLanguage(r)
	s.settingsMu.RUnlock()
	if localized, ok := rawBody.(map[string]any); ok {
		knownLanguages := make(map[string]struct{})
		for _, value := range i18n.Languages() {
			knownLanguages[value] = struct{}{}
		}
		for value := range localized {
			if value == "default" {
				continue
			}
			if _, exists := knownLanguages[value]; !exists {
				s.warnOperatorContent(name, "unknown language key")
				break
			}
		}
	}

	format := "md"
	if name == "header" || name == "footer" {
		format = "html"
	}
	if rawFormat != nil {
		configured, ok := rawFormat.(string)
		if !ok {
			s.warnOperatorContent(name, "invalid format type")
			return "", "", false
		}
		format = strings.ToLower(strings.TrimSpace(configured))
	}
	if format != "md" && format != "html" && format != "txt" || (name == "header" || name == "footer") && format != "html" {
		s.warnOperatorContent(name, "unsupported format")
		return "", "", false
	}
	body, ok := operatorContentBody(rawBody, language)
	if !ok {
		if rawBody != nil {
			s.warnOperatorContent(name, "invalid or unavailable body")
		}
		return "", "", false
	}
	if len(body) > maxOperatorPageBody {
		s.warnOperatorContent(name, "body exceeds 256 KiB")
		return "", "", false
	}
	body = s.operatorContentVariables(body)
	if strings.TrimSpace(body) == "" {
		return "", format, false
	}
	return body, format, true
}

func validOperatorContentName(name string) bool {
	switch name {
	case "header", "about", "privacy", "terms", "footer":
		return true
	default:
		return false
	}
}

func operatorContentBody(raw any, language string) (string, bool) {
	if body, ok := raw.(string); ok {
		return body, true
	}
	localized, ok := raw.(map[string]any)
	if !ok {
		return "", false
	}
	if body, ok := localized[language].(string); ok {
		return body, true
	}
	body, ok := localized["default"].(string)
	return body, ok
}

func (s *Server) warnOperatorContent(name, reason string) {
	if _, loaded := s.operatorContentWarns.LoadOrStore(name, struct{}{}); !loaded {
		slog.Warn("operator page content ignored", "key", "branding.content."+name, "reason", reason)
	}
}

func (s *Server) operatorContentVariables(body string) string {
	projectName := s.options.ProjectName
	if projectName == "" {
		projectName = "Casanon"
	}
	projectOrg := s.options.ProjectOrg
	if projectOrg == "" {
		projectOrg = "webappsgo"
	}
	buildDate := time.Now().UTC().Format("January 02, 2006 at 15:04:05 MST")
	if parsed, err := time.Parse(time.RFC3339, s.options.BuildDate); err == nil {
		buildDate = parsed.UTC().Format("January 02, 2006 at 15:04:05 MST")
	}
	values := map[string]string{
		"{current_year}":    time.Now().UTC().Format("2006"),
		"{project_name}":    projectName,
		"{project_org}":     projectOrg,
		"{project_version}": s.options.Version,
		"{build_datetime}":  buildDate,
		"{onion_address}":   "",
		"{i2p_address}":     "",
	}
	if state := s.currentTorFeature(); s.options.TorExpose && state.Enabled && state.Running && state.Hostname != "" {
		values["{onion_address}"] = state.Hostname
	}
	if state := s.currentI2PFeature(); s.options.I2PExpose && state.Enabled && state.Running && state.Hostname != "" {
		values["{i2p_address}"] = state.Hostname
	}
	replacer := strings.NewReplacer(operatorContentPairs(values)...)
	return replacer.Replace(body)
}

func operatorContentPairs(values map[string]string) []string {
	pairs := make([]string, 0, len(values)*2)
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		pairs = append(pairs, key, values[key])
	}
	return pairs
}

func (s *Server) operatorHTML(r *http.Request, name string) template.HTML {
	body, format, ok := s.operatorSource(r, name)
	if !ok || strings.TrimSpace(body) == "" {
		return ""
	}
	return s.renderOperatorBody(name, body, format)
}

func (s *Server) renderOperatorBody(name, body, format string) template.HTML {
	strict := name == "header" || name == "footer"
	var rendered []byte
	switch format {
	case "md":
		rendered = []byte(renderOperatorMarkdown(body))
	case "txt":
		for _, paragraph := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n\n") {
			paragraph = strings.TrimSpace(paragraph)
			if paragraph == "" {
				continue
			}
			rendered = append(rendered, []byte("<p>"+stdhtml.EscapeString(strings.ReplaceAll(paragraph, "\n", " "))+"</p>")...)
		}
	case "html":
		leveled, err := relevelOperatorHTML(body)
		if err != nil {
			s.warnOperatorContent(name, "invalid HTML fragment")
			return ""
		}
		rendered = []byte(leveled)
	default:
		return ""
	}
	policy := operatorHTMLPolicy(strict)
	safe := policy.SanitizeBytes(rendered)
	safe = removeContactLinks(safe)
	if len(bytes.TrimSpace(safe)) == 0 {
		s.warnOperatorContent(name, "content was removed by the HTML policy")
		return ""
	}
	return template.HTML(safe)
}

func operatorHTMLPolicy(strict bool) *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements("p", "br", "span", "div", "strong", "b", "em", "i", "u", "s", "small", "h3", "h4", "h5", "h6", "ul", "ol", "li", "a", "img")
	policy.AllowAttrs("href", "title", "target", "rel").OnElements("a")
	policy.AllowAttrs("src", "alt", "title", "width", "height").OnElements("img")
	policy.AllowAttrs("class", "id").Globally()
	policy.AllowURLSchemes("https")
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	if !strict {
		policy.AllowElements("table", "thead", "tbody", "tr", "th", "td", "pre", "code", "blockquote", "hr", "dl", "dt", "dd", "sup", "sub")
		policy.AllowAttrs("align").OnElements("th", "td")
		policy.AllowAttrs("class").OnElements("code")
	}
	return policy
}

func relevelOperatorHTML(fragment string) (string, error) {
	context := &xhtml.Node{Type: xhtml.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := xhtml.ParseFragment(strings.NewReader(fragment), context)
	if err != nil {
		return "", err
	}
	minimum := 7
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if level := headingLevel(node); level > 0 && level < minimum {
			minimum = level
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	for _, node := range nodes {
		visit(node)
	}
	if minimum <= 6 {
		visit = func(node *xhtml.Node) {
			if level := headingLevel(node); level > 0 {
				mapped := 3 + level - minimum
				if mapped > 6 {
					mapped = 6
				}
				node.Data = "h" + string(rune('0'+mapped))
				node.DataAtom = atom.Lookup([]byte(node.Data))
			}
			for child := node.FirstChild; child != nil; child = child.NextSibling {
				visit(child)
			}
		}
		for _, node := range nodes {
			visit(node)
		}
	}
	var output bytes.Buffer
	for _, node := range nodes {
		if err := xhtml.Render(&output, node); err != nil {
			return "", err
		}
	}
	return output.String(), nil
}

func headingLevel(node *xhtml.Node) int {
	if node.Type != xhtml.ElementNode || len(node.Data) != 2 || node.Data[0] != 'h' || node.Data[1] < '1' || node.Data[1] > '6' {
		return 0
	}
	return int(node.Data[1] - '0')
}

func removeContactLinks(fragment []byte) []byte {
	context := &xhtml.Node{Type: xhtml.ElementNode, DataAtom: atom.Div, Data: "div"}
	nodes, err := xhtml.ParseFragment(bytes.NewReader(fragment), context)
	if err != nil {
		return nil
	}
	var visit func(*xhtml.Node)
	visit = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "a" {
			for index := 0; index < len(node.Attr); index++ {
				if node.Attr[index].Key != "href" || !isContactPath(node.Attr[index].Val) {
					continue
				}
				node.Attr = append(node.Attr[:index], node.Attr[index+1:]...)
				index--
			}
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			visit(child)
		}
	}
	var output bytes.Buffer
	for _, node := range nodes {
		visit(node)
		if err := xhtml.Render(&output, node); err != nil {
			return nil
		}
	}
	return output.Bytes()
}

func isContactPath(value string) bool {
	parsed, err := url.Parse(value)
	if err != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSuffix(parsed.Path, "/"), "/server/contact")
}

func (s *Server) applyOperatorBranding(r *http.Request, page *PublicPage) {
	page.OperatorHeader = s.operatorHTML(r, "header")
	page.OperatorFooter = s.operatorHTML(r, "footer")
	switch r.URL.Path {
	case "/server/about":
		page.OperatorAbout = s.operatorHTML(r, "about")
	case "/server/privacy":
		page.OperatorPrivacy = s.operatorHTML(r, "privacy")
	case "/server/terms":
		page.OperatorTerms = s.operatorHTML(r, "terms")
		if page.OperatorTerms != "" {
			page.Sections = []PublicSection{{ID: "operator-terms"}}
		}
	}
}
