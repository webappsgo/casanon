package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/webappsgo/casanon/src/config"
	"github.com/webappsgo/casanon/src/storage"
)

type dnsUpdateKeyImport struct {
	configured    bool
	path          string
	credentials   map[string]string
	groupReadable bool
	readErr       error
}

func readStartupDNSUpdateKey(configDir string) dnsUpdateKeyImport {
	credentials, path, configured, groupReadable, err := config.ReadDNSUpdateTSIGFile(configDir)
	result := dnsUpdateKeyImport{configured: configured, path: path, credentials: credentials, groupReadable: groupReadable, readErr: err}
	if err != nil {
		reason := "configuration_read_failed"
		if configured {
			reason = "invalid_or_unreadable_file"
		}
		slog.Error("RFC 2136 DNS key file import failed", "key", "ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_FILE", "path", path, "reason", reason)
	} else if configured && groupReadable {
		slog.Warn("RFC 2136 DNS key file is readable by group or others", "key", "ssl.letsencrypt.dns_credentials.DNSUPDATE_TSIG_FILE", "path", path)
	}
	return result
}

func applyStartupDNSUpdateKey(ctx context.Context, configDir string, store *storage.Store, imported dnsUpdateKeyImport) error {
	if !imported.configured || imported.readErr != nil {
		return nil
	}
	if store == nil {
		return errors.New("database is unavailable for DNS credential import")
	}
	credentials, err := config.ReadLetsEncryptDNSCredentials(configDir)
	if err != nil {
		return fmt.Errorf("read stored DNS credentials: %w", err)
	}
	changed := make([]string, 0, len(imported.credentials))
	for name, value := range imported.credentials {
		if name == "DNSUPDATE_NAMESERVER" && credentials[name] != "" {
			continue
		}
		if credentials[name] != value {
			credentials[name] = value
			changed = append(changed, name)
		}
	}
	if len(changed) == 0 {
		return nil
	}
	if err := config.SaveLetsEncryptDNSCredentials(configDir, credentials); err != nil {
		return fmt.Errorf("save imported DNS credentials: %w", err)
	}
	if err := store.RecordConfigUpdatedEvent(ctx, changed); err != nil {
		return fmt.Errorf("record DNS credential import: %w", err)
	}
	slog.Info("imported RFC 2136 DNS key file values", "keys", changed)
	return nil
}
