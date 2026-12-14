package models

import (
	"errors"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	"github.com/supabase/auth/internal/storage"
)

// Cloud installs the policy and its three SQL entry points together. A standalone
// GoTrue database has none. Never cache a negative lookup across a rolling upgrade,
// or a new policy could remain invisible until the next GoTrue restart.
func hasManagedDomainPolicy(tx *storage.Connection, signature string) (bool, error) {
	var state struct {
		Installed bool `db:"installed"`
		Available bool `db:"available"`
	}
	err := tx.RawQuery(`SELECT pg_catalog.to_regclass('public.af_managed_domain') IS NOT NULL AS installed,
		pg_catalog.to_regprocedure(?) IS NOT NULL AS available`, signature).First(&state)
	if err != nil {
		return false, err
	}
	if state.Installed && !state.Available {
		return false, errors.New("incomplete managed domain policy installation")
	}
	return state.Available, nil
}

// ManagedSessionPolicy describes the decision for an authenticated user and
// session. A missing deadline leaves the existing session lifetime unchanged.
type ManagedSessionPolicy struct {
	Allowed   bool       `db:"allowed"`
	ExpiresAt *time.Time `db:"expires_at"`
}

// ErrManagedSessionBusy indicates a concurrent policy change. The caller can
// retry the grant after rolling back the transaction, including any rotation.
var ErrManagedSessionBusy = errors.New("session policy is being updated")

// CheckManagedSession consults the current verified-domain policy, using the
// persisted authentication source rather than token or profile metadata. Issue
// and refresh callers must use the transaction that writes the session.
func CheckManagedSession(tx *storage.Connection, userID uuid.UUID, session *Session) (ManagedSessionPolicy, error) {
	var sessionID *uuid.UUID
	if session != nil {
		if session.UserID != userID {
			return ManagedSessionPolicy{}, nil
		}
		sessionID = &session.ID
	}
	available, err := hasManagedDomainPolicy(tx, "public.af_managed_session_policy(uuid,uuid)")
	if err != nil {
		return ManagedSessionPolicy{}, err
	}
	if !available {
		return ManagedSessionPolicy{Allowed: true}, nil
	}
	var policy ManagedSessionPolicy
	err = tx.RawQuery("SELECT allowed, expires_at FROM public.af_managed_session_policy(?::uuid, ?::uuid)",
		userID, sessionID).First(&policy)
	// Cloud uses FOR SHARE NOWAIT to avoid waiting while holding Auth locks.
	var postgresError interface{ SQLState() string }
	if errors.As(err, &postgresError) && postgresError.SQLState() == "55P03" {
		return ManagedSessionPolicy{}, ErrManagedSessionBusy
	}
	return policy, err
}

// ApplyManagedSessionPolicy is used for both interactive and delegated grants.
// Preserve an earlier SAML or OAuth deadline. Refresh must never extend the
// original absolute deadline, including after a policy has been relaxed.
func ApplyManagedSessionPolicy(tx *storage.Connection, userID uuid.UUID, session *Session) (ManagedSessionPolicy, error) {
	policy, err := CheckManagedSession(tx, userID, session)
	if err != nil || !policy.Allowed || policy.ExpiresAt == nil {
		return policy, err
	}
	if session.NotAfter == nil || session.NotAfter.After(*policy.ExpiresAt) {
		var saved struct {
			NotAfter time.Time `db:"not_after"`
		}
		if err := tx.RawQuery(`UPDATE sessions SET not_after = LEAST(not_after, ?::timestamptz)
			WHERE id = ? AND user_id = ? RETURNING not_after`, *policy.ExpiresAt, session.ID, userID).First(&saved); err != nil {
			return ManagedSessionPolicy{}, err
		}
		session.NotAfter = &saved.NotAfter
	}
	policy.ExpiresAt = session.NotAfter
	return policy, nil
}

// FindSignInProviderByDomain uses the required provider or the first configured
// choice for clients that only send a domain. Keep the legacy uniqueness lookup
// separate so administrators can still manage each provider's original domains.
func FindSignInProviderByDomain(tx *storage.Connection, domain string) (*SSOProvider, error) {
	available, err := hasManagedDomainPolicy(tx, "public.af_managed_sso_route(text)")
	if err != nil {
		return nil, err
	}
	if available {
		var route struct {
			ID *uuid.UUID `db:"id"`
		}
		if err := tx.RawQuery("SELECT public.af_managed_sso_route(?::text) AS id",
			strings.ToLower(strings.TrimSpace(domain))).First(&route); err != nil {
			return nil, err
		}
		if route.ID != nil {
			return FindSSOProviderByID(tx, *route.ID)
		}
	}
	return FindSSOProviderByDomain(tx, domain)
}

// ManagedProviderInUse must be called with the provider locked for update,
// which serializes deletion and disabling with Cloud's policy changes.
func ManagedProviderInUse(tx *storage.Connection, id uuid.UUID) (bool, error) {
	available, err := hasManagedDomainPolicy(tx, "public.af_managed_provider_in_use(uuid)")
	if err != nil || !available {
		return false, err
	}
	var inUse bool
	err = tx.RawQuery("SELECT public.af_managed_provider_in_use(?::uuid)", id).First(&inUse)
	return inUse, err
}
