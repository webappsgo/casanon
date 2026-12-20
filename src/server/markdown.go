package server

import (
	"bytes"
	"html/template"

	"github.com/microcosm-cc/bluemonday"
	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/text"
)

func renderMarkdown(markdown string) template.HTML {
	return renderMarkdownAtLevel(markdown, 2, false)
}

func renderMarkdownAtLevel(markdown string, minimumHeading int, relevel bool) template.HTML {
	source := []byte(markdown)
	engine := goldmark.New()
	document := engine.Parser().Parse(text.NewReader(source))
	shallowestHeading := 7
	if err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if heading, ok := node.(*ast.Heading); ok && entering && heading.Level < shallowestHeading {
			shallowestHeading = heading.Level
		}
		return ast.WalkContinue, nil
	}); err != nil {
		return ""
	}
	if err := ast.Walk(document, func(node ast.Node, entering bool) (ast.WalkStatus, error) {
		if heading, ok := node.(*ast.Heading); ok && entering {
			if relevel && shallowestHeading <= 6 {
				heading.Level = minimumHeading + heading.Level - shallowestHeading
			} else {
				heading.Level++
			}
			if heading.Level > 6 {
				heading.Level = 6
			}
		}
		return ast.WalkContinue, nil
	}); err != nil {
		return ""
	}
	var rendered bytes.Buffer
	if err := engine.Renderer().Render(&rendered, source, document); err != nil {
		return ""
	}
	return template.HTML(markdownHTMLPolicy(true).SanitizeBytes(rendered.Bytes()))
}

func markdownHTMLPolicy(allowExternal bool) *bluemonday.Policy {
	policy := bluemonday.NewPolicy()
	policy.AllowElements(
		"p", "br", "hr", "h2", "h3", "h4", "h5", "h6",
		"ul", "ol", "li", "strong", "em", "del", "s",
		"a", "blockquote", "pre", "code", "table", "thead", "tbody",
		"tr", "th", "td", "dl", "dt", "dd", "sup", "sub",
	)
	policy.AllowAttrs("href", "title").OnElements("a")
	policy.AllowAttrs("align").OnElements("th", "td")
	policy.AllowAttrs("class").OnElements("code")
	if allowExternal {
		policy.AllowURLSchemes("https")
	}
	policy.AllowRelativeURLs(true)
	policy.RequireNoReferrerOnLinks(true)
	return policy
}

func renderOperatorMarkdown(markdown string) template.HTML {
	return renderMarkdownAtLevel(markdown, 3, true)
}

func renderPolicyMarkdown(markdown string) template.HTML {
	rendered := renderMarkdownAtLevel(markdown, 2, false)
	policy := markdownHTMLPolicy(false)
	return template.HTML(policy.Sanitize(string(rendered)))
}
