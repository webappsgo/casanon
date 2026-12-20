package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"net/http"
	"strings"
	"time"
)

type atomFeedDocument struct {
	XMLName xml.Name        `xml:"http://www.w3.org/2005/Atom feed"`
	Title   string          `xml:"title"`
	ID      string          `xml:"id"`
	Updated string          `xml:"updated"`
	Links   []atomFeedLink  `xml:"link"`
	Entries []atomFeedEntry `xml:"entry,omitempty"`
}

type atomFeedLink struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr,omitempty"`
	Type string `xml:"type,attr,omitempty"`
}

type atomFeedEntry struct {
	Title   string `xml:"title"`
	ID      string `xml:"id"`
	Updated string `xml:"updated"`
}

type rssFeedDocument struct {
	XMLName       xml.Name       `xml:"rss"`
	AtomNamespace string         `xml:"xmlns:atom,attr"`
	Version       string         `xml:"version,attr"`
	Channel       rssFeedChannel `xml:"channel"`
}

type rssFeedChannel struct {
	Title       string         `xml:"title"`
	Link        string         `xml:"link"`
	Description string         `xml:"description"`
	SelfLink    rssFeedSelf    `xml:"atom:link"`
	Updated     string         `xml:"lastBuildDate"`
	Items       []rssFeedEntry `xml:"item,omitempty"`
}

type rssFeedEntry struct {
	Title       string `xml:"title"`
	Link        string `xml:"link"`
	Description string `xml:"description"`
	GUID        string `xml:"guid"`
	Published   string `xml:"pubDate"`
}

type rssFeedSelf struct {
	Href string `xml:"href,attr"`
	Rel  string `xml:"rel,attr"`
	Type string `xml:"type,attr"`
}

func (s *Server) feedMetadata(r *http.Request) (title string, updated time.Time, ok bool) {
	title = s.options.ProjectName
	if title == "" {
		title = "Casanon"
	}
	s.settingsMu.RLock()
	if configured, exists := s.options.ServerSettings["branding.title"].(string); exists && strings.TrimSpace(configured) != "" {
		title = strings.TrimSpace(configured)
	}
	if configured, exists := s.options.ServerSettings["seo.feed.title"].(string); exists && strings.TrimSpace(configured) != "" {
		title = strings.TrimSpace(configured)
	}
	s.settingsMu.RUnlock()
	updated, err := time.Parse(time.RFC3339, s.options.BuildDate)
	if err != nil {
		updated = time.Now().UTC()
	}
	_, ok = BuildAbsoluteURL(r, "/feed.xml")
	return title, updated.UTC(), ok
}

func (s *Server) atomFeed(w http.ResponseWriter, r *http.Request) {
	title, updated, ok := s.feedMetadata(r)
	if !ok {
		http.Error(w, "Feed origin is unavailable.", http.StatusServiceUnavailable)
		return
	}
	feedURL, _ := BuildAbsoluteURL(r, "/feed.xml")
	document := atomFeedDocument{Title: title, ID: feedURL, Updated: updated.Format(time.RFC3339), Links: []atomFeedLink{{Href: feedURL, Rel: "self", Type: "application/atom+xml"}, {Href: feedURL}}}
	data, err := xml.Marshal(document)
	if err != nil {
		http.Error(w, "Feed could not be generated.", http.StatusInternalServerError)
		return
	}
	data = append([]byte(xml.Header), data...)
	s.serveFeed(w, r, "application/atom+xml; charset=utf-8", updated, data)
}

func (s *Server) rssFeed(w http.ResponseWriter, r *http.Request) {
	title, updated, ok := s.feedMetadata(r)
	if !ok {
		http.Error(w, "Feed origin is unavailable.", http.StatusServiceUnavailable)
		return
	}
	feedURL, _ := BuildAbsoluteURL(r, "/rss.xml")
	document := rssFeedDocument{AtomNamespace: "http://www.w3.org/2005/Atom", Version: "2.0", Channel: rssFeedChannel{Title: title, Link: feedURL, Description: title + " public updates", SelfLink: rssFeedSelf{Href: feedURL, Rel: "self", Type: "application/rss+xml"}, Updated: updated.Format(time.RFC1123Z)}}
	data, err := xml.Marshal(document)
	if err != nil {
		http.Error(w, "Feed could not be generated.", http.StatusInternalServerError)
		return
	}
	data = append([]byte(xml.Header), data...)
	s.serveFeed(w, r, "application/rss+xml; charset=utf-8", updated, data)
}

func (s *Server) serveFeed(w http.ResponseWriter, r *http.Request, contentType string, updated time.Time, data []byte) {
	digest := sha256.Sum256(data)
	etag := `"` + hex.EncodeToString(digest[:]) + `"`
	lastModified := updated.UTC().Truncate(time.Second)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set("ETag", etag)
	w.Header().Set("Last-Modified", lastModified.Format(http.TimeFormat))
	if values := r.Header.Values("If-None-Match"); len(values) > 0 {
		if feedETagMatches(values, etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else if since, err := http.ParseTime(r.Header.Get("If-Modified-Since")); err == nil && !lastModified.After(since) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(data)
	}
}

func feedETagMatches(values []string, current string) bool {
	for _, value := range values {
		for _, candidate := range strings.Split(value, ",") {
			candidate = strings.TrimSpace(candidate)
			if candidate == "*" || candidate == current || strings.TrimPrefix(candidate, "W/") == current {
				return true
			}
		}
	}
	return false
}
