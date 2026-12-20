package server

import (
	"errors"
	"fmt"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/casanon/src/scheduler"
	"github.com/webappsgo/casanon/src/storage"
)

func (s *Server) adminScheduler(w http.ResponseWriter, r *http.Request, admin storage.Admin) {
	tasks, err := s.store.SchedulerTasks(r.Context())
	if err != nil {
		http.Error(w, "Scheduler status is unavailable.", http.StatusServiceUnavailable)
		return
	}
	preferences, err := s.store.AdminPreferences(r.Context(), admin.ID)
	if err != nil {
		http.Error(w, "Administrator preferences are unavailable.", http.StatusServiceUnavailable)
		return
	}
	zone := requestDateTimeZone(r, adminTimeZone())
	csrfToken := adminCSRFValue(r)
	var content strings.Builder
	content.WriteString(`<header class="page-header"><h1 class="page-title">Scheduler</h1><p class="page-lead">Scheduled task status and recent execution history.</p></header>`)
	content.WriteString(`<section class="section-card" aria-labelledby="scheduler-tasks-title"><h2 id="scheduler-tasks-title">Scheduled tasks</h2><p>Times shown in ` + html.EscapeString(zone.String()) + `.</p><div class="table-wrapper"><table class="data-table"><caption>Scheduled task status and controls</caption><thead><tr><th scope="col">Task</th><th scope="col">Type</th><th scope="col">Status</th><th scope="col">Schedule</th><th scope="col">Last run</th><th scope="col">Next run</th><th scope="col">Results</th><th scope="col">Actions</th></tr></thead><tbody>`)
	if len(tasks) == 0 {
		content.WriteString(`<tr><td colspan="8">No scheduled tasks are registered.</td></tr>`)
	}
	for _, task := range tasks {
		status := task.LastStatus
		if status == "" {
			status = "pending"
		}
		if !task.Enabled {
			status = "disabled"
		}
		lastRun := "—"
		if task.LastRun != nil {
			lastRun = formatAdminDateTime(*task.LastRun, preferences, zone)
		}
		nextRun := "—"
		if task.NextRun != nil {
			nextRun = formatAdminDateTime(*task.NextRun, preferences, zone)
		}
		adminPath := url.PathEscape(s.adminPath)
		taskPath := url.PathEscape(task.ID)
		canDisable := s.options.Scheduler != nil && s.options.Scheduler.CanDisable(task.ID)
		fmt.Fprintf(&content, `<tr><th scope="row">%s</th><td>%s</td><td>%s</td><td><form method="post" action="/server/%s/scheduler/%s"><input type="hidden" name="csrf_token" value="%s"><input type="hidden" name="enabled" value="%t"><label class="visually-hidden" for="schedule-%s">Schedule for %s</label><input id="schedule-%s" name="schedule" value="%s" required><button class="btn btn-secondary" type="submit">Save schedule</button></form></td><td><time>%s</time></td><td><time>%s</time></td><td>%d successful, %d failed</td><td><form method="post" action="/server/%s/scheduler/%s/run"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">Run now</button></form>`, html.EscapeString(task.Name), html.EscapeString(task.TaskType), html.EscapeString(status), adminPath, taskPath, html.EscapeString(csrfToken), task.Enabled, html.EscapeString(task.ID), html.EscapeString(task.Name), html.EscapeString(task.ID), html.EscapeString(task.Schedule), html.EscapeString(lastRun), html.EscapeString(nextRun), task.RunCount, task.FailCount, adminPath, taskPath, html.EscapeString(csrfToken))
		if canDisable {
			action, label := "disable", "Disable"
			if !task.Enabled {
				action, label = "enable", "Enable"
			}
			fmt.Fprintf(&content, `<form method="post" action="/server/%s/scheduler/%s/%s"><input type="hidden" name="csrf_token" value="%s"><button class="btn btn-secondary" type="submit">%s task</button></form>`, adminPath, taskPath, action, html.EscapeString(csrfToken), label)
		}
		content.WriteString(`</td></tr>`)
	}
	content.WriteString(`</tbody></table></div></section>`)
	for _, task := range tasks {
		runs, err := s.store.SchedulerHistory(r.Context(), task.ID, 100)
		if err != nil {
			http.Error(w, "Scheduler history is unavailable.", http.StatusServiceUnavailable)
			return
		}
		fmt.Fprintf(&content, `<section class="section-card" aria-labelledby="scheduler-history-%s"><h2 id="scheduler-history-%s">%s history</h2>`, html.EscapeString(task.ID), html.EscapeString(task.ID), html.EscapeString(task.Name))
		if len(runs) == 0 {
			content.WriteString(`<p>No runs recorded.</p></section>`)
			continue
		}
		content.WriteString(`<div class="table-wrapper"><table class="data-table"><caption>Recent runs of ` + html.EscapeString(task.Name) + `</caption><thead><tr><th scope="col">Started</th><th scope="col">Duration</th><th scope="col">Status</th><th scope="col">Details</th></tr></thead><tbody>`)
		for _, run := range runs {
			duration := "running"
			if run.FinishedAt != nil {
				duration = fmt.Sprintf("%d ms", run.DurationMS)
			}
			details := run.Error
			if details == "" {
				details = "—"
			}
			fmt.Fprintf(&content, `<tr><td><time datetime="%s">%s</time></td><td>%s</td><td>%s</td><td>%s</td></tr>`, run.StartedAt.UTC().Format(time.RFC3339), html.EscapeString(formatAdminDateTime(run.StartedAt, preferences, zone)), html.EscapeString(duration), html.EscapeString(run.Status), html.EscapeString(details))
		}
		content.WriteString(`</tbody></table></div></section>`)
	}
	s.renderAdminPage(w, r, admin, AdminPageData{Title: "Scheduler", Username: admin.Username, Version: s.options.Version, AdminPath: s.adminPath, CSRFToken: csrfToken, ActiveNav: "scheduler", Status: "Status unavailable", Content: template.HTML(content.String())})
}

func (s *Server) adminSchedulerSettings(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if s.options.Scheduler == nil {
		http.Error(w, "Scheduler is unavailable.", http.StatusServiceUnavailable)
		return
	}
	task, exists, err := s.findSchedulerTask(r, r.PathValue("id"))
	if err != nil {
		http.Error(w, "Scheduler status is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if !exists {
		http.NotFound(w, r)
		return
	}
	enabled := task.Enabled
	if r.Form.Has("enabled") {
		switch r.FormValue("enabled") {
		case "true":
			enabled = true
		case "false":
			enabled = false
		default:
			http.Error(w, "Scheduler enabled state is invalid.", http.StatusUnprocessableEntity)
			return
		}
	}
	if err := s.options.Scheduler.UpdateSettings(r.Context(), task.ID, r.FormValue("schedule"), enabled); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, scheduler.ErrTaskRunning) {
			status = http.StatusConflict
		} else if errors.Is(err, scheduler.ErrUnknownTask) {
			status = http.StatusNotFound
		} else if !errors.Is(err, scheduler.ErrTaskRequired) && !errors.Is(err, scheduler.ErrInvalidSchedule) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, "Scheduler settings could not be saved.", status)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/scheduler", http.StatusSeeOther)
}

func (s *Server) adminSchedulerEnable(w http.ResponseWriter, r *http.Request) {
	s.adminSchedulerToggle(w, r, true)
}

func (s *Server) adminSchedulerDisable(w http.ResponseWriter, r *http.Request) {
	s.adminSchedulerToggle(w, r, false)
}

func (s *Server) adminSchedulerToggle(w http.ResponseWriter, r *http.Request, enabled bool) {
	if _, ok := s.adminForRequest(w, r); !ok {
		return
	}
	if s.options.Scheduler == nil {
		http.Error(w, "Scheduler is unavailable.", http.StatusServiceUnavailable)
		return
	}
	task, exists, err := s.findSchedulerTask(r, r.PathValue("id"))
	if err != nil {
		http.Error(w, "Scheduler status is unavailable.", http.StatusServiceUnavailable)
		return
	}
	if !exists {
		http.NotFound(w, r)
		return
	}
	if err := s.options.Scheduler.UpdateSettings(r.Context(), task.ID, task.Schedule, enabled); err != nil {
		status := http.StatusUnprocessableEntity
		if errors.Is(err, scheduler.ErrTaskRunning) {
			status = http.StatusConflict
		} else if errors.Is(err, scheduler.ErrUnknownTask) {
			status = http.StatusNotFound
		} else if !errors.Is(err, scheduler.ErrTaskRequired) {
			status = http.StatusServiceUnavailable
		}
		http.Error(w, "Scheduler task state could not be changed.", status)
		return
	}
	http.Redirect(w, r, "/server/"+s.adminPath+"/scheduler", http.StatusSeeOther)
}
