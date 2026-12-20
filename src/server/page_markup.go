package server

import (
	"bytes"
	"html"
	"sort"
	"strconv"
	"strings"

	xhtml "golang.org/x/net/html"
)

type pageMarkupPatch struct {
	start       int
	end         int
	replacement []byte
}

type pageMarkupCard struct {
	tag         string
	openStart   int
	openEnd     int
	openRaw     []byte
	closeStart  int
	closeEnd    int
	closeRaw    []byte
	parent      *pageMarkupCard
	childCard   bool
	heading     *pageMarkupHeading
	ariaLabelID string
}

type pageMarkupHeading struct {
	start    int
	end      int
	openRaw  []byte
	id       string
	text     strings.Builder
}

func normalizeRenderedPageMarkup(markup []byte) []byte {
	usedIDs := pageMarkupIDs(markup)
	patches := make([]pageMarkupPatch, 0)
	var sections []*pageMarkupCard
	var cards []*pageMarkupCard
	var heading *pageMarkupHeading
	sequence := 0
	cursor := 0
	tokenizer := xhtml.NewTokenizer(bytes.NewReader(markup))
	for {
		tokenType := tokenizer.Next()
		if tokenType == xhtml.ErrorToken {
			break
		}
		raw := append([]byte(nil), tokenizer.Raw()...)
		start := cursor
		end := start + len(raw)
		cursor = end
		token := tokenizer.Token()
		if heading != nil {
			if tokenType == xhtml.TextToken {
				heading.text.WriteString(token.Data)
			}
			if tokenType == xhtml.EndTagToken && token.Data == "h2" {
				heading.end = end
				heading = nil
			}
		}
		if tokenType == xhtml.StartTagToken || tokenType == xhtml.SelfClosingTagToken {
			attributes := markupAttributes(token.Attr)
			if token.Data == "section" && tokenType != xhtml.SelfClosingTagToken {
				if pageHasClass(attributes["class"], "section-card") {
					var parent *pageMarkupCard
					if len(cards) > 0 {
						parent = cards[len(cards)-1]
						parent.childCard = true
					}
					card := &pageMarkupCard{tag: token.Data, openStart: start, openEnd: end, openRaw: raw, parent: parent, ariaLabelID: attributes["aria-labelledby"]}
					cards = append(cards, card)
					sections = append(sections, card)
				} else {
					sections = append(sections, nil)
				}
			}
			if token.Data == "h2" && heading == nil && len(cards) > 0 {
				heading = &pageMarkupHeading{start: start, openRaw: raw, id: attributes["id"]}
				cards[len(cards)-1].heading = heading
			}
		}
		if tokenType == xhtml.EndTagToken && token.Data == "section" && len(sections) > 0 {
				section := sections[len(sections)-1]
				sections = sections[:len(sections)-1]
				if section != nil {
					section.closeStart = start
					section.closeEnd = end
					section.closeRaw = raw
					cards = removeLastCard(cards, section)
					sequence = appendCardPatches(&patches, section, usedIDs, sequence)
				}
		}
	}
	if len(patches) == 0 {
		return markup
	}
	sort.Slice(patches, func(i, j int) bool { return patches[i].start > patches[j].start })
	result := append([]byte(nil), markup...)
	for _, patch := range patches {
		result = append(result[:patch.start], append(patch.replacement, result[patch.end:]...)...)
	}
	return result
}

func pageMarkupIDs(markup []byte) map[string]struct{} {
	used := make(map[string]struct{})
	tokenizer := xhtml.NewTokenizer(bytes.NewReader(markup))
	for {
		if tokenizer.Next() == xhtml.ErrorToken {
			return used
		}
		for _, attribute := range tokenizer.Token().Attr {
			if attribute.Key == "id" && attribute.Val != "" {
				used[attribute.Val] = struct{}{}
			}
		}
	}
}

func markupAttributes(attributes []xhtml.Attribute) map[string]string {
	values := make(map[string]string, len(attributes))
	for _, attribute := range attributes {
		values[attribute.Key] = attribute.Val
	}
	return values
}

func pageHasClass(value, target string) bool {
	for _, class := range strings.Fields(value) {
		if class == target {
			return true
		}
	}
	return false
}

func removeLastCard(cards []*pageMarkupCard, target *pageMarkupCard) []*pageMarkupCard {
	for index := len(cards) - 1; index >= 0; index-- {
		if cards[index] == target {
			return cards[:index]
		}
	}
	return cards
}

func appendCardPatches(patches *[]pageMarkupPatch, card *pageMarkupCard, usedIDs map[string]struct{}, sequence int) int {
	if card.heading == nil || strings.TrimSpace(card.heading.text.String()) == "" {
		if card.childCard {
			open := formattedMarkupTag("div", markupAttributesFromRaw(card.openRaw), true)
			*patches = append(*patches, pageMarkupPatch{start: card.openStart, end: card.openEnd, replacement: open})
			close := []byte("</div>")
			*patches = append(*patches, pageMarkupPatch{start: card.closeStart, end: card.closeEnd, replacement: close})
			if card.heading != nil && card.heading.end > card.heading.start {
				*patches = append(*patches, pageMarkupPatch{start: card.heading.start, end: card.heading.end})
			}
		}
		return sequence
	}
	headingID := card.heading.id
	if headingID == "" {
		for {
			sequence++
			candidate := "section-card-heading-" + strconv.Itoa(sequence)
			if _, exists := usedIDs[candidate]; !exists {
				headingID = candidate
				usedIDs[candidate] = struct{}{}
				break
			}
		}
		headingTag := formattedMarkupTag("h2", markupAttributesFromRaw(card.heading.openRaw), false, "id", headingID)
		*patches = append(*patches, pageMarkupPatch{start: card.heading.start, end: card.heading.start + len(card.heading.openRaw), replacement: headingTag})
	}
	if card.ariaLabelID != headingID {
		cardTag := formattedMarkupTag(card.tag, markupAttributesFromRaw(card.openRaw), false, "aria-labelledby", headingID)
		*patches = append(*patches, pageMarkupPatch{start: card.openStart, end: card.openEnd, replacement: cardTag})
	}
	return sequence
}

func markupAttributesFromRaw(raw []byte) map[string]string {
	tokenizer := xhtml.NewTokenizer(bytes.NewReader(raw))
	if tokenizer.Next() != xhtml.StartTagToken && tokenizer.Token().Type != xhtml.SelfClosingTagToken {
		return nil
	}
	return markupAttributes(tokenizer.Token().Attr)
}

func formattedMarkupTag(name string, attributes map[string]string, removeCardClass bool, replacements ...string) []byte {
	for index := 0; index+1 < len(replacements); index += 2 {
		attributes[replacements[index]] = replacements[index+1]
	}
	if removeCardClass {
		classes := strings.Fields(attributes["class"])
		kept := classes[:0]
		for _, class := range classes {
			if class != "section-card" {
				kept = append(kept, class)
			}
		}
		attributes["class"] = strings.Join(kept, " ")
	}
	var tag strings.Builder
	tag.WriteByte('<')
	tag.WriteString(name)
	for key, value := range attributes {
		if value == "" && key != "aria-label" && key != "aria-labelledby" {
			continue
		}
		tag.WriteByte(' ')
		tag.WriteString(key)
		tag.WriteString(`="`)
		tag.WriteString(html.EscapeString(value))
		tag.WriteByte('"')
	}
	tag.WriteByte('>')
	return []byte(tag.String())
}
