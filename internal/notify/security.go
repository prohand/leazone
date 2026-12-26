package notify

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/prohand/leazone/internal/auth"
)

const (
	// TokenWarn: an API token that expires within this delay is reported.
	TokenWarn = 7 * 24 * time.Hour
	// lockEvery is the least time between two messages about locked logins,
	// whatever the delay chosen: strangers decide how often it happens, and
	// must not drown the other alerts.
	lockEvery = time.Hour
	// auditWarn is the part of the audit log in use from which it is reported.
	auditWarn = 0.9
)

func (m *Monitor) checkSecurity(ctx context.Context) {
	if m.Src.Locked != nil {
		if list, err := m.Src.Locked(ctx); err == nil {
			m.checkLocked(ctx, list)
		}
	}
	m.checkAdmins(ctx)
	if m.Src.Tokens != nil {
		if list, err := m.Src.Tokens(ctx); err == nil {
			m.checkTokens(ctx, list)
		}
	}
	if m.Src.AuditSize != nil {
		if n, most, err := m.Src.AuditSize(ctx); err == nil {
			m.checkAudit(ctx, n, most)
		}
	}
}

func (m *Monitor) checkLocked(ctx context.Context, list []auth.LockedLogin) {
	// Wrong codes come after a good password: told apart, and at once.
	for _, mfa := range []bool{true, false} {
		var lines []string
		for _, l := range list {
			if l.MFA != mfa {
				continue
			}
			switch {
			case l.Username == "":
				lines = append(lines, "adresse "+l.IP)
			case l.IP == "":
				lines = append(lines, "compte "+l.Username)
			default:
				lines = append(lines, "compte "+l.Username+" depuis "+l.IP)
			}
		}
		key, now := "login", m.S.now()
		ev := Event{Type: EvLocked, Scope: ScopeCluster, Severity: SevWarning, Title: "Connexion bloquée après trop d'échecs",
			Text: "Trop de mots de passe faux : " + strings.Join(lines, ", ") + ". Le journal d'audit donne le détail."}
		if mfa {
			key = "mfa"
			ev.Severity, ev.Title = SevCritical, "Codes de connexion faux à répétition"
			ev.Text = "Le mot de passe était bon, mais pas le second facteur : " + strings.Join(lines, ", ") +
				". Si ce n'est pas la personne elle-même, changez son mot de passe."
		}
		if ev.Key = key; len(lines) == 0 || now.Sub(m.lockSent[key]) < lockEvery {
			continue
		}
		if m.S.Notify(ctx, ev) {
			if m.lockSent == nil {
				m.lockSent = map[string]time.Time{}
			}
			m.lockSent[key] = now
		}
	}
}

// checkAdmins reports the accounts that became administrator since the last
// check, whatever the way: interface, SSO, command line, other node. The ones
// there at start are the reference.
func (m *Monitor) checkAdmins(ctx context.Context) {
	if m.Src.Admins == nil {
		return
	}
	admins, err := m.Src.Admins(ctx)
	if err != nil {
		return
	}
	if m.admins != nil {
		for id, name := range admins {
			if _, known := m.admins[id]; !known {
				m.S.Notify(ctx, Event{Type: EvAdmin, Key: id, Scope: ScopeCluster, Severity: SevWarning, Title: "Nouvel administrateur : " + name,
					Text: "Le compte " + name + " a maintenant tous les droits. Si ce n'est pas voulu, désactivez-le et regardez le journal d'audit."})
			}
		}
	}
	m.admins = admins
}

func (m *Monitor) checkTokens(ctx context.Context, list []auth.ExpiringToken) {
	keep := map[string]bool{}
	for _, t := range list {
		keep[t.ID] = true
		m.S.Raise(ctx, Event{Type: EvToken, Key: t.ID, Scope: ScopeCluster, Severity: SevWarning, Title: "Jeton d'API bientôt expiré : " + t.Name,
			Text: fmt.Sprintf("Le jeton %s de %s ne marchera plus après le %s : créez-en un autre et changez-le dans le programme qui s'en sert.",
				t.Name, t.Username, t.ExpiresAt.Format("02/01/2006"))})
	}
	m.S.Forget(EvToken, keep)
}

func (m *Monitor) checkAudit(ctx context.Context, n, most int) {
	ev := Event{Type: EvAudit, Key: "audit", Scope: ScopeLocal, Severity: SevWarning, Title: "Journal d'audit presque plein sur " + m.S.Node,
		Text: fmt.Sprintf("Il a %d lignes sur %d : au-delà, les plus anciennes sont effacées. Exportez-le si vous voulez les garder, et regardez ce qui en écrit autant.", n, most)}
	if float64(n) >= auditWarn*float64(most) {
		m.S.Raise(ctx, ev)
		return
	}
	m.S.Resolve(ctx, Event{Type: EvAudit, Key: "audit", Scope: ScopeLocal, Title: "Place retrouvée dans le journal d'audit de " + m.S.Node,
		Text: fmt.Sprintf("Il a %d lignes sur %d.", n, most)})
}
