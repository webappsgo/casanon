//go:build !windows

package app

import (
	"reflect"
	"testing"

	"github.com/webappsgo/casanon/src/config"
)

func TestFilterDaemonFlag(t *testing.T) {
	input := []string{"--config", "/tmp/config", "--daemon", "--mode=development", "--daemon=true"}
	want := []string{"--config", "/tmp/config", "--mode=development"}
	if got := filterDaemonFlag(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered daemon arguments = %#v, want %#v", got, want)
	}
}

func TestMaybeDaemonizeSkipsServiceInvocation(t *testing.T) {
	parent, err := MaybeDaemonize(config.ServerConfig{Daemon: true, Service: "start"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if parent {
		t.Fatal("service invocation was daemonized")
	}
}

func TestMaybeDaemonizeSkipsDaemonChild(t *testing.T) {
	t.Setenv("_DAEMON_CHILD", "1")
	parent, err := MaybeDaemonize(config.ServerConfig{Daemon: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if parent {
		t.Fatal("daemon child tried to daemonize again")
	}
}
