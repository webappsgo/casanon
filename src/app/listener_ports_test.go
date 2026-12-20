package app

import "testing"

func TestListenerPorts(t *testing.T) {
	tests := []struct {
		name      string
		value     string
		ssl       bool
		http      string
		https     string
		dual      bool
		wantError bool
	}{
		{name: "http", value: "8080", http: "8080"},
		{name: "default https port", value: "443", https: "443"},
		{name: "ssl override", value: "8443", ssl: true, https: "8443"},
		{name: "dual", value: "80,443", http: "80", https: "443", dual: true},
		{name: "same ports", value: "80,80", wantError: true},
		{name: "extra ports", value: "80,443,8443", wantError: true},
		{name: "whitespace", value: "80, 443", wantError: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			httpPort, httpsPort, dual, err := listenerPorts(test.value, test.ssl)
			if (err != nil) != test.wantError {
				t.Fatalf("listenerPorts() error = %v, wantError %t", err, test.wantError)
			}
			if err == nil && (httpPort != test.http || httpsPort != test.https || dual != test.dual) {
				t.Fatalf("listenerPorts() = (%q, %q, %t), want (%q, %q, %t)", httpPort, httpsPort, dual, test.http, test.https, test.dual)
			}
		})
	}
}
