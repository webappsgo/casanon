package server

import (
	"strings"
	"testing"

	xhtml "golang.org/x/net/html"
)

func TestNormalizeRenderedPageMarkupLabelsCardsAndFlattensWrappers(t *testing.T) {
	markup := []byte(`<main><section class="section-card stack"><h2></h2><section class="section-card"><h2>Details</h2><p>Body</p></section></section></main>`)
	result := string(normalizeRenderedPageMarkup(markup))
	if strings.Contains(result, `<section class="section-card stack">`) || strings.Contains(result, `<h2></h2>`) {
		t.Fatalf("unheaded wrapper card was not flattened: %s", result)
	}
	document, err := xhtml.Parse(strings.NewReader(result))
	if err != nil {
		t.Fatal(err)
	}
	var cards []*xhtml.Node
	var collect func(*xhtml.Node)
	collect = func(node *xhtml.Node) {
		if node.Type == xhtml.ElementNode && node.Data == "section" && htmlHasClass(nodeAttribute(node, "class"), "section-card") {
			cards = append(cards, node)
		}
		for child := node.FirstChild; child != nil; child = child.NextSibling {
			collect(child)
		}
	}
	collect(document)
	if len(cards) != 1 {
		t.Fatalf("rendered card count = %d, want 1: %s", len(cards), result)
	}
	headingID := nodeAttribute(cards[0].FirstChild, "id")
	if headingID == "" || nodeAttribute(cards[0], "aria-labelledby") != headingID {
		t.Fatalf("card heading association is missing: %s", result)
	}
}
