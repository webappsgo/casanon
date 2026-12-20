package email

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

func TestManagerProbesAndSendsTestMessageThroughConfiguredRelay(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	captured := make(chan string, 1)
	serverDone := make(chan error, 1)
	go func() {
		for connectionNumber := 0; connectionNumber < 2; connectionNumber++ {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				serverDone <- acceptErr
				return
			}
			message, serveErr := servePlainSMTPConnection(connection)
			_ = connection.Close()
			if serveErr != nil {
				serverDone <- serveErr
				return
			}
			if message != "" {
				captured <- message
			}
		}
		serverDone <- nil
	}()
	address := listener.Addr().(*net.TCPAddr)
	manager := &Manager{}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := manager.Configure(ctx, Config{Host: "127.0.0.1", Port: address.Port, TLS: "none", FromName: "Casanon", FromEmail: "no-reply@example.test", Timeout: time.Second}); err != nil {
		t.Fatalf("Configure(): %v", err)
	}
	if !manager.Available() {
		t.Fatal("manager did not become available after a successful probe")
	}
	if err := manager.SendTest(ctx, "admin@example.test", "<Casanon>", "https://example.test/?a=1&b=2"); err != nil {
		t.Fatalf("SendTest(): %v", err)
	}
	message := <-captured
	for _, expected := range []string{"To: admin@example.test", "Subject: [TEST] <Casanon> email transport", "&lt;Casanon&gt;", "https://example.test/?a=3D1&amp;=\r\nb=3D2"} {
		if !strings.Contains(message, expected) {
			t.Errorf("test email missing %q in %q", expected, message)
		}
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("SMTP relay: %v", err)
	}
	if err := manager.Configure(ctx, Config{Host: "127.0.0.1", Port: 0}); err == nil || manager.Available() {
		t.Fatal("invalid SMTP configuration left the manager available")
	}
}

func servePlainSMTPConnection(connection net.Conn) (string, error) {
	reader := bufio.NewReader(connection)
	if _, err := fmt.Fprint(connection, "220 relay.example.test ESMTP\r\n"); err != nil {
		return "", err
	}
	data := false
	var message strings.Builder
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return "", err
		}
		command := strings.TrimRight(line, "\r\n")
		if data {
			if command == "." {
				data = false
				if _, err := fmt.Fprint(connection, "250 queued\r\n"); err != nil {
					return "", err
				}
				continue
			}
			message.WriteString(line)
			continue
		}
		switch {
		case strings.HasPrefix(strings.ToUpper(command), "EHLO "):
			_, err = fmt.Fprint(connection, "250 relay.example.test\r\n")
		case strings.HasPrefix(strings.ToUpper(command), "MAIL FROM:"):
			_, err = fmt.Fprint(connection, "250 sender accepted\r\n")
		case strings.HasPrefix(strings.ToUpper(command), "RCPT TO:"):
			_, err = fmt.Fprint(connection, "250 recipient accepted\r\n")
		case strings.EqualFold(command, "DATA"):
			data = true
			_, err = fmt.Fprint(connection, "354 send message\r\n")
		case strings.EqualFold(command, "QUIT"):
			_, err = fmt.Fprint(connection, "221 bye\r\n")
			return message.String(), err
		default:
			return "", fmt.Errorf("unexpected SMTP command %q", command)
		}
		if err != nil {
			return "", err
		}
	}
}
