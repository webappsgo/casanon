package storage

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
)

type CaptchaChallenge struct {
	ID        string
	Answer    string
	ExpiresAt time.Time
}

type SecurityReport struct {
	TrackingID         string
	IDWindow           int64
	Severity           string
	Component          string
	Status             string
	BodyEncrypted      []byte
	BodyAlgorithm      string
	ContactEncrypted   []byte
	ResearcherLanguage string
	CreditPreference   string
	CreditName         *string
	ResearcherComment  string
	DisclosureDate     *string
	CVERequested       bool
	CVEID              *string
	TokenHash          string
	TokenLastUsed      *string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	ClosedAt           *time.Time
}

type NewSecurityReport struct {
	TrackingID         string
	IDWindow           int64
	Severity           string
	Component          string
	BodyEncrypted      []byte
	BodyAlgorithm      string
	ContactEncrypted   []byte
	ResearcherLanguage string
	CreditPreference   string
	CreditName         *string
	CVERequested       bool
	TokenHash          string
}

type SecurityReportUpdate struct {
	Status            string
	Severity          string
	ResearcherComment string
	DisclosureDate    *string
	CVEID             *string
}

func (s *Store) PutCaptchaChallenge(ctx context.Context, challenge CaptchaChallenge) error {
	if challenge.ID == "" || challenge.Answer == "" || !challenge.ExpiresAt.After(time.Now()) {
		return errors.New("captcha challenge is invalid")
	}
	hash := captchaAnswerHash(challenge.ID, challenge.Answer)
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`, challenge.ID, hash, challenge.ExpiresAt.Unix())
	return err
}

func (s *Store) ConsumeCaptchaChallenge(ctx context.Context, id, answer string, now time.Time) (bool, error) {
	if id == "" || answer == "" {
		return false, nil
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	var stored string
	var expires int64
	err = tx.QueryRowContext(ctx, `SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`, id).Scan(&stored, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	valid := expires >= now.Unix() && subtle.ConstantTimeCompare([]byte(stored), []byte(captchaAnswerHash(id, answer))) == 1
	if _, err := tx.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE id = ?`, id); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return valid, nil
}

func (s *Store) CleanupCaptchaChallenges(ctx context.Context, before time.Time) (int64, error) {
	result, err := s.dbHandles().serverWrite.ExecContext(ctx, `DELETE FROM captcha_challenges WHERE expires_at < ?`, before.Unix())
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func captchaAnswerHash(id, answer string) string {
	hash := sha256.Sum256([]byte(id + ":" + strings.TrimSpace(answer)))
	return hex.EncodeToString(hash[:])
}

func (s *Store) CreateSecurityReport(ctx context.Context, report NewSecurityReport) error {
	if report.TrackingID == "" || report.IDWindow < 0 || len(report.BodyEncrypted) == 0 || report.TokenHash == "" {
		return errors.New("security report is incomplete")
	}
	if report.ResearcherLanguage == "" {
		report.ResearcherLanguage = "en"
	}
	if report.CreditPreference == "" {
		report.CreditPreference = "no"
	}
	_, err := s.dbHandles().serverWrite.ExecContext(ctx, `INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, contact_enc, researcher_language, credit_pref, credit_name, cve_requested, token_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		report.TrackingID, report.IDWindow, report.Severity, report.Component, report.BodyEncrypted, report.BodyAlgorithm, report.ContactEncrypted, report.ResearcherLanguage, report.CreditPreference, report.CreditName, report.CVERequested, report.TokenHash)
	return err
}

func (s *Store) SecurityReport(ctx context.Context, trackingID string) (SecurityReport, error) {
	return scanSecurityReport(s.queryRowForQuery(ctx, s.dbHandles().serverRead, `SELECT tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, researcher_language, credit_pref, credit_name, researcher_comment, disclosure_date, cve_requested, cve_id, token_hash, token_last_used, created_at, updated_at, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID))
}

func (s *Store) ListSecurityReports(ctx context.Context, status string, limit int) (reports []SecurityReport, err error) {
	if limit < 1 || limit > 500 {
		limit = 100
	}
	query := `SELECT tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, researcher_language, credit_pref, credit_name, researcher_comment, disclosure_date, cve_requested, cve_id, token_hash, token_last_used, created_at, updated_at, closed_at FROM security_reports`
	args := []any{}
	if status != "" {
		query += ` WHERE status = ?`
		args = append(args, status)
	}
	query += ` ORDER BY created_at DESC LIMIT ?`
	args = append(args, limit)
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	reports = make([]SecurityReport, 0)
	for rows.Next() {
		report, err := scanSecurityReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, report)
	}
	return reports, rows.Err()
}

func (s *Store) UpdateSecurityReport(ctx context.Context, trackingID string, update SecurityReportUpdate) (string, error) {
	if update.Status != "received" && update.Status != "triaged" && update.Status != "confirmed" && update.Status != "patching" && update.Status != "disclosed" && update.Status != "wont_fix" {
		return "", errors.New("security report status is invalid")
	}
	if update.Severity != "critical" && update.Severity != "high" && update.Severity != "medium" && update.Severity != "low" && update.Severity != "informational" {
		return "", errors.New("security report severity is invalid")
	}
	if len([]rune(update.ResearcherComment)) > 2000 {
		return "", errors.New("researcher comment exceeds 2000 characters")
	}
	if update.CVEID != nil && *update.CVEID != "" {
		if !strings.HasPrefix(*update.CVEID, "CVE-") || len(*update.CVEID) < 13 {
			return "", errors.New("CVE identifier is invalid")
		}
	}
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()
	var oldStatus, creditPref string
	var creditName sql.NullString
	var closedAt sql.NullInt64
	var priorSeverity string
	err = tx.QueryRowContext(ctx, `SELECT status, credit_pref, credit_name, severity, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&oldStatus, &creditPref, &creditName, &priorSeverity, &closedAt)
	if err != nil {
		return "", err
	}
	if oldStatus != update.Status && !validSecurityStatusAdvance(oldStatus, update.Status) {
		return "", errors.New("security report status cannot move backward")
	}
	var disclosure any
	if update.DisclosureDate != nil && *update.DisclosureDate != "" {
		if _, err := time.Parse("2006-01-02", *update.DisclosureDate); err != nil {
			return "", errors.New("disclosure date must be an ISO 8601 date")
		}
		disclosure = *update.DisclosureDate
	}
	var cve any
	if update.CVEID != nil && *update.CVEID != "" {
		cve = *update.CVEID
	}
	var closed any
	if update.Status == "disclosed" || update.Status == "wont_fix" {
		if closedAt.Valid {
			closed = closedAt.Int64
		} else {
			closed = time.Now().UTC().Unix()
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET status = ?, severity = ?, researcher_comment = ?, disclosure_date = ?, cve_id = ?, updated_at = ?, closed_at = ? WHERE tracking_id = ?`, update.Status, update.Severity, update.ResearcherComment, disclosure, cve, time.Now().UTC().Unix(), closed, trackingID); err != nil {
		return "", err
	}
	if update.Status == "disclosed" && creditPref != "no" {
		credit := ""
		switch creditPref {
		case "name", "handle":
			credit = creditName.String
		case "anon":
			var count int
			if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM security_thanks WHERE credit LIKE ?`, "Anonymous Researcher #%").Scan(&count); err != nil {
				return "", err
			}
			credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
		}
		if credit != "" {
			_, err := tx.ExecContext(ctx, `INSERT INTO security_thanks (tracking_id, credit, severity, disclosed_on) VALUES (?, ?, ?, ?) ON CONFLICT(tracking_id) DO NOTHING`, trackingID, credit, update.Severity, time.Now().UTC().Format("2006-01-02"))
			if err != nil {
				return "", err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return oldStatus, nil
}

func (s *Store) ConsumeSecurityStatusToken(ctx context.Context, trackingID, tokenHash string, now time.Time) (SecurityReport, error) {
	tx, err := s.dbHandles().serverWrite.BeginTx(ctx, nil)
	if err != nil {
		return SecurityReport{}, err
	}
	defer func() { _ = tx.Rollback() }()
	report, err := scanSecurityReport(tx.QueryRowContext(ctx, `SELECT tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, researcher_language, credit_pref, credit_name, researcher_comment, disclosure_date, cve_requested, cve_id, token_hash, token_last_used, created_at, updated_at, closed_at FROM security_reports WHERE tracking_id = ?`, trackingID))
	if err != nil {
		return SecurityReport{}, err
	}
	if subtle.ConstantTimeCompare([]byte(report.TokenHash), []byte(tokenHash)) != 1 {
		return SecurityReport{}, sql.ErrNoRows
	}
	if report.TokenLastUsed != nil && *report.TokenLastUsed == now.UTC().Format("2006-01-02") {
		return SecurityReport{}, errors.New("security report status token has already been used today")
	}
	if report.ClosedAt != nil && now.UTC().After(report.ClosedAt.Add(30*24*time.Hour)) {
		return SecurityReport{}, sql.ErrNoRows
	}
	if _, err := tx.ExecContext(ctx, `UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ?`, now.UTC().Format("2006-01-02"), trackingID); err != nil {
		return SecurityReport{}, err
	}
	if err := tx.Commit(); err != nil {
		return SecurityReport{}, err
	}
	return report, nil
}

func (s *Store) SecurityThanks(ctx context.Context) (entries []map[string]string, err error) {
	rows, err := s.queryRowsForQuery(ctx, s.dbHandles().serverRead, `SELECT credit, disclosed_on, severity FROM security_thanks WHERE visible = 1 ORDER BY disclosed_on DESC, tracking_id DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, rows.Close()) }()
	entries = make([]map[string]string, 0)
	for rows.Next() {
		var credit, date, severity string
		if err := rows.Scan(&credit, &date, &severity); err != nil {
			return nil, err
		}
		entries = append(entries, map[string]string{"credit": credit, "date": date, "severity": severity})
	}
	return entries, rows.Err()
}

type securityReportScanner interface {
	Scan(...any) error
}

func scanSecurityReport(scanner securityReportScanner) (SecurityReport, error) {
	var report SecurityReport
	var creditName, disclosureDate, cveID, tokenLastUsed sql.NullString
	var cveRequested int
	var createdAt, updatedAt int64
	var closedAt sql.NullInt64
	err := scanner.Scan(&report.TrackingID, &report.IDWindow, &report.Severity, &report.Component, &report.Status, &report.BodyEncrypted, &report.BodyAlgorithm, &report.ContactEncrypted, &report.ResearcherLanguage, &report.CreditPreference, &creditName, &report.ResearcherComment, &disclosureDate, &cveRequested, &cveID, &report.TokenHash, &tokenLastUsed, &createdAt, &updatedAt, &closedAt)
	if err != nil {
		return SecurityReport{}, err
	}
	if creditName.Valid {
		report.CreditName = &creditName.String
	}
	if disclosureDate.Valid {
		report.DisclosureDate = &disclosureDate.String
	}
	if cveID.Valid {
		report.CVEID = &cveID.String
	}
	if tokenLastUsed.Valid {
		report.TokenLastUsed = &tokenLastUsed.String
	}
	report.CVERequested = cveRequested != 0
	report.CreatedAt, report.UpdatedAt = time.Unix(createdAt, 0).UTC(), time.Unix(updatedAt, 0).UTC()
	if closedAt.Valid {
		closed := time.Unix(closedAt.Int64, 0).UTC()
		report.ClosedAt = &closed
	}
	return report, nil
}

func validSecurityStatusAdvance(old, next string) bool {
	order := map[string]int{"received": 0, "triaged": 1, "confirmed": 2, "patching": 3, "disclosed": 4}
	if next == "wont_fix" {
		return old != "disclosed" && old != "wont_fix"
	}
	oldOrder, oldValid := order[old]
	nextOrder, nextValid := order[next]
	return oldValid && nextValid && nextOrder >= oldOrder
}
