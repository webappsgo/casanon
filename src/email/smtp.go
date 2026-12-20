package email

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/netip"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Host      string
	Port      int
	Username  string
	Password  string
	TLS       string
	FromName  string
	FromEmail string
	FQDN      string
	Timeout   time.Duration
}

type Message struct {
	To            string
	ReplyTo       string
	Subject       string
	Text          string
	HTML          string
	AutoSubmitted string
}

type Transport struct {
	config Config
}

func NewTransport(config Config) (*Transport, error) {
	config.Host = strings.Trim(config.Host, "[]")
	if config.Port < 1 || config.Port > 65535 {
		return nil, errors.New("SMTP port must be between 1 and 65535")
	}
	if config.TLS == "" {
		config.TLS = "auto"
	}
	switch config.TLS {
	case "auto", "starttls", "tls", "none":
	default:
		return nil, fmt.Errorf("unsupported SMTP TLS mode %q", config.TLS)
	}
	if config.Timeout <= 0 {
		config.Timeout = 10 * time.Second
	}
	if config.FQDN == "" {
		config.FQDN = "localhost"
	}
	return &Transport{config: config}, nil
}

func (t *Transport) Probe(ctx context.Context) error {
	client, err := t.connect(ctx)
	if err != nil {
		return err
	}
	return client.Quit()
}

func (t *Transport) Send(ctx context.Context, message Message) error {
	data, from, recipient, err := t.message(message)
	if err != nil {
		return err
	}
	client, err := t.connect(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	if err := client.Rcpt(recipient); err != nil {
		return fmt.Errorf("SMTP RCPT TO: %w", err)
	}
	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}
	if _, err := writer.Write(data); err != nil {
		_ = writer.Close()
		return fmt.Errorf("write SMTP message: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish SMTP message: %w", err)
	}
	return client.Quit()
}

func (t *Transport) connect(ctx context.Context) (*smtp.Client, error) {
	address := net.JoinHostPort(t.config.Host, strconv.Itoa(t.config.Port))
	dialer := net.Dialer{Timeout: t.config.Timeout}
	connection, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("connect to SMTP server: %w", err)
	}
	deadline := time.Now().Add(t.config.Timeout)
	if deadlineCtx, ok := ctx.Deadline(); ok && deadlineCtx.Before(deadline) {
		deadline = deadlineCtx
	}
	if err := connection.SetDeadline(deadline); err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("set SMTP deadline: %w", err)
	}
	tlsEstablished := false
	if t.implicitTLS() {
		secure := tls.Client(connection, t.tlsConfig())
		if err := secure.HandshakeContext(ctx); err != nil {
			_ = connection.Close()
			return nil, fmt.Errorf("establish SMTP TLS: %w", err)
		}
		connection = secure
		tlsEstablished = true
	}
	client, err := smtp.NewClient(connection, t.config.Host)
	if err != nil {
		_ = connection.Close()
		return nil, fmt.Errorf("SMTP handshake: %w", err)
	}
	if !t.implicitTLS() && t.shouldStartTLS(client) {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(t.tlsConfig()); err != nil {
				_ = client.Close()
				return nil, fmt.Errorf("SMTP STARTTLS: %w", err)
			}
			tlsEstablished = true
		} else if t.config.TLS == "starttls" || t.config.TLS == "auto" && t.config.Username != "" {
			_ = client.Close()
			return nil, errors.New("SMTP server does not offer STARTTLS")
		}
	}
	if t.config.Username != "" {
		if !tlsEstablished {
			_ = client.Close()
			return nil, errors.New("SMTP authentication requires TLS")
		}
		auth := smtp.PlainAuth("", t.config.Username, t.config.Password, t.config.Host)
		if err := client.Auth(auth); err != nil {
			_ = client.Close()
			return nil, fmt.Errorf("SMTP authentication: %w", err)
		}
	}
	return client, nil
}

func (t *Transport) implicitTLS() bool {
	return t.config.TLS == "tls" || t.config.TLS == "auto" && t.config.Port == 465
}

func (t *Transport) shouldStartTLS(client *smtp.Client) bool {
	return t.config.TLS == "starttls" || t.config.TLS == "auto"
}

func (t *Transport) tlsConfig() *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12, ServerName: t.config.Host}
	address, err := netip.ParseAddr(strings.Trim(t.config.Host, "[]"))
	if err == nil && (address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.Is4() && netip.MustParsePrefix("100.64.0.0/10").Contains(address)) {
		config.InsecureSkipVerify = true
	}
	return config
}

func (t *Transport) message(message Message) ([]byte, string, string, error) {
	if containsNewline(message.To) || containsNewline(message.ReplyTo) || containsNewline(message.Subject) || containsNewline(t.config.FromName) || containsNewline(t.config.FromEmail) {
		return nil, "", "", errors.New("email headers cannot contain CR or LF")
	}
	if message.Subject == "" || strings.TrimSpace(message.Subject) == "" {
		return nil, "", "", errors.New("email subject cannot be empty")
	}
	if strings.TrimSpace(message.Text) == "" {
		return nil, "", "", errors.New("plain-text email body cannot be empty")
	}
	from, err := mail.ParseAddress(t.config.FromEmail)
	if err != nil || from.Address != t.config.FromEmail {
		return nil, "", "", errors.New("configured SMTP sender address is invalid")
	}
	to, err := mail.ParseAddress(message.To)
	if err != nil || to.Address != message.To {
		return nil, "", "", errors.New("email recipient address is invalid")
	}
	if message.ReplyTo != "" {
		replyTo, parseErr := mail.ParseAddress(message.ReplyTo)
		if parseErr != nil || replyTo.Address != message.ReplyTo {
			return nil, "", "", errors.New("email reply-to address is invalid")
		}
	}
	fromName := t.config.FromName
	if t.config.FromName == "" {
		fromName = from.Address
	}
	if err := validateHeader(fromName); err != nil {
		return nil, "", "", err
	}
	if err := validateHeader(message.Subject); err != nil {
		return nil, "", "", err
	}
	textBody := message.Text
	if message.HTML == "" {
		message.HTML = "<pre>" + htmlEscape(message.Text) + "</pre>"
	}
	boundary, err := randomBoundary()
	if err != nil {
		return nil, "", "", err
	}
	messageID, err := randomMessageID(t.config.FQDN)
	if err != nil {
		return nil, "", "", err
	}
	autoSubmitted := message.AutoSubmitted
	if autoSubmitted == "" {
		autoSubmitted = "auto-generated"
	}
	if err := validateHeader(autoSubmitted); err != nil {
		return nil, "", "", err
	}
	var output strings.Builder
	writeHeader(&output, "From", (&mail.Address{Name: fromName, Address: from.Address}).String())
	writeHeader(&output, "To", to.Address)
	if message.ReplyTo != "" {
		writeHeader(&output, "Reply-To", message.ReplyTo)
	}
	writeHeader(&output, "Subject", mime.QEncoding.Encode("UTF-8", message.Subject))
	writeHeader(&output, "Date", time.Now().Format(time.RFC1123Z))
	writeHeader(&output, "Message-ID", messageID)
	writeHeader(&output, "MIME-Version", "1.0")
	writeHeader(&output, "Auto-Submitted", autoSubmitted)
	fmt.Fprintf(&output, "Content-Type: multipart/alternative; boundary=%q\r\n\r\n", boundary)
	fmt.Fprintf(&output, "--%s\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	if err := writeQuotedPrintable(&output, textBody); err != nil {
		return nil, "", "", err
	}
	fmt.Fprintf(&output, "\r\n--%s\r\nContent-Type: text/html; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n", boundary)
	if err := writeQuotedPrintable(&output, message.HTML); err != nil {
		return nil, "", "", err
	}
	fmt.Fprintf(&output, "\r\n--%s--\r\n", boundary)
	return []byte(output.String()), from.Address, to.Address, nil
}

func writeHeader(output *strings.Builder, name, value string) {
	prefix := name + ": "
	lineLength := len(prefix)
	output.WriteString(prefix)
	for index, part := range strings.Split(value, " ") {
		if index > 0 {
			if lineLength+1+len(part) > 78 {
				output.WriteString("\r\n ")
				lineLength = 1
			} else {
				output.WriteByte(' ')
				lineLength++
			}
		}
		output.WriteString(part)
		lineLength += len(part)
	}
	output.WriteString("\r\n")
}

func writeQuotedPrintable(output io.Writer, value string) error {
	writer := quotedprintable.NewWriter(output)
	if _, err := io.WriteString(writer, normalizeNewlines(value)); err != nil {
		_ = writer.Close()
		return err
	}
	return writer.Close()
}

func randomBoundary() (string, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate MIME boundary: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

func randomMessageID(fqdn string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate message ID: %w", err)
	}
	if containsNewline(fqdn) || strings.ContainsAny(fqdn, " <>@") {
		fqdn = "localhost"
	}
	return fmt.Sprintf("<%x@%s>", raw, fqdn), nil
}

func validateHeader(value string) error {
	if containsNewline(value) {
		return errors.New("email headers cannot contain CR or LF")
	}
	return nil
}

func containsNewline(value string) bool {
	return strings.ContainsAny(value, "\r\n")
}

func normalizeNewlines(value string) string {
	value = strings.ReplaceAll(value, "\r\n", "\n")
	value = strings.ReplaceAll(value, "\r", "\n")
	return strings.ReplaceAll(value, "\n", "\r\n")
}

func htmlEscape(value string) string {
	value = strings.ReplaceAll(value, "&", "&amp;")
	value = strings.ReplaceAll(value, "<", "&lt;")
	value = strings.ReplaceAll(value, ">", "&gt;")
	value = strings.ReplaceAll(value, "\"", "&#34;")
	return strings.ReplaceAll(value, "'", "&#39;")
}
