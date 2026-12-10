package models

import (
	"database/sql"
	"errors"
	"strings"

	"github.com/gofrs/uuid"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/storage"
)

// These errors describe expected admission failures, not database failures. The
// API translates them into stable callback codes without exposing account IDs.
var (
	ErrSAMLProvisioningRequired  = errors.New("SAML sign-in requires an eligible provisioned account")
	ErrSAMLIdentityConflict      = errors.New("SAML identity conflicts with the provisioned account")
	ErrSAMLProvisionedUserBanned = errors.New("SAML provisioned user is banned")
)

// determineSCIMSAMLLinking returns nil for a legacy provider. For an opted-in
// provider it never returns CreateAccount: the administrator trusts only accounts
// registered by the selected provisioning connections, not every matching email.
// The caller's transaction holds the provider and canonical-user fences through
// identity attachment and token issuance. No provisioning-service tables or HTTP
// calls participate in this authentication transaction.
func determineSCIMSAMLLinking(tx *storage.Connection, config *conf.GlobalConfiguration, email provider.Email, aud, providerName, subject string) (*AccountLinkingResult, error) {
	if !strings.HasPrefix(providerName, "sso:") {
		return nil, nil
	}
	providerID, err := uuid.FromString(strings.TrimPrefix(providerName, "sso:"))
	if err != nil {
		return nil, nil
	}
	sso, err := lockSAMLProvider(tx, providerID)
	if err != nil {
		return nil, err
	}
	if sso == nil || !sso.SCIMRequired {
		return nil, nil
	}
	if !sso.IsEnabled() || !email.Verified || subject == "" {
		return nil, ErrSAMLProvisioningRequired
	}
	email.Email = strings.ToLower(strings.TrimSpace(email.Email))
	if email.Email == "" {
		return nil, ErrSAMLProvisioningRequired
	}

	identity, err := FindIdentityByIdAndProvider(tx, subject, providerName)
	if err != nil && !IsNotFoundError(err) {
		return nil, err
	}
	var userID uuid.UUID
	if identity != nil {
		userID = identity.UserID
	} else {
		// Several workspace connections may provision the same canonical user.
		// LIMIT 2 detects different accounts without selecting an arbitrary one.
		var candidates []struct {
			ID uuid.UUID `db:"id"`
		}
		err = tx.RawQuery(`SELECT DISTINCT u.id FROM users u
			JOIN sso_scim_users b ON b.user_id = u.id
			JOIN sso_scim_connections c ON c.connection_id = b.connection_id
			WHERE u.instance_id = ? AND u.aud = ? AND lower(u.email) = ?
			  AND c.sso_provider_id = ? AND c.enabled AND b.eligible AND b.provisioned_email = ?
			ORDER BY u.id LIMIT 2`, uuid.Nil, aud, email.Email, providerID, email.Email).All(&candidates)
		if err != nil {
			return nil, err
		}
		if len(candidates) == 0 {
			return nil, ErrSAMLProvisioningRequired
		} else if len(candidates) != 1 {
			return nil, ErrSAMLIdentityConflict
		}
		userID = candidates[0].ID
	}

	user, err := lockSCIMProvisionedUser(tx, config, providerID, userID, aud)
	if err != nil {
		return nil, err
	}
	if strings.ToLower(strings.TrimSpace(user.GetEmail())) != email.Email {
		return nil, ErrSAMLIdentityConflict
	}

	// Re-check the identity after taking the user lock: another first sign-in may
	// have attached it while this request was resolving the candidate account.
	identity, err = FindIdentityByIdAndProvider(tx, subject, providerName)
	if err != nil && !IsNotFoundError(err) {
		return nil, err
	}
	var sameProvider []*Identity
	if err = tx.Q().Where("user_id = ? AND provider = ?", user.ID, providerName).All(&sameProvider); err != nil {
		return nil, err
	}
	if identity != nil {
		if identity.UserID != user.ID || len(sameProvider) != 1 || sameProvider[0].ID != identity.ID {
			return nil, ErrSAMLIdentityConflict
		}
		return &AccountLinkingResult{Decision: AccountExists, User: user, Identities: []*Identity{identity}, LinkingDomain: providerName, CandidateEmail: email}, nil
	}
	if len(sameProvider) != 0 {
		return nil, ErrSAMLIdentityConflict
	}
	return &AccountLinkingResult{Decision: LinkAccount, User: user, LinkingDomain: providerName, CandidateEmail: email}, nil
}

// lockSCIMProvisionedUser uses the same canonical-user fence as the SQL binding
// writer. The provider must already be locked before entering this function.
func lockSCIMProvisionedUser(tx *storage.Connection, config *conf.GlobalConfiguration, providerID, userID uuid.UUID, aud string) (*User, error) {
	// Eligibility writes and explicit duplicate repairs use this same auth-user
	// row lock. Re-read eligibility after acquiring it so committed deactivation
	// cannot be bypassed by an earlier candidate lookup.
	var locked struct {
		ID         uuid.UUID `db:"id"`
		SuperAdmin bool      `db:"protected"`
	}
	err := tx.RawQuery(`SELECT id, (coalesce(is_super_admin, false)
		OR coalesce((raw_app_meta_data->>'is_system_admin')::boolean, false)) AS protected
		FROM users WHERE id = ? AND instance_id = ? AND aud = ? FOR UPDATE`, userID, uuid.Nil, aud).First(&locked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSAMLIdentityConflict
	} else if err != nil {
		return nil, err
	}
	user, err := FindUserByID(tx, locked.ID)
	if err != nil {
		return nil, err
	}
	if user.DeletedAt != nil || user.IsAnonymous || user.Role != config.JWT.DefaultGroupName {
		return nil, ErrSAMLIdentityConflict
	}
	if locked.SuperAdmin || user.EmailConfirmedAt == nil {
		return nil, ErrSAMLIdentityConflict
	}
	if user.IsBanned() {
		return nil, ErrSAMLProvisionedUserBanned
	}
	var eligible bool
	err = tx.RawQuery(`SELECT EXISTS (SELECT 1 FROM sso_scim_users b
		JOIN sso_scim_connections c ON c.connection_id = b.connection_id
		WHERE b.user_id = ? AND b.eligible AND c.enabled AND c.sso_provider_id = ?
		  AND b.provisioned_email = ?)`, user.ID, providerID, strings.ToLower(strings.TrimSpace(user.GetEmail()))).First(&eligible)
	if err != nil {
		return nil, err
	}
	if !eligible {
		return nil, ErrSAMLProvisioningRequired
	}

	return user, nil
}

// LockSCIMSAMLUser fences token issuance against provisioning and trust changes.
// A legacy provider keeps its existing policy. Call it before locking a session,
// so repair and refresh consistently acquire provider, user, then session locks.
func LockSCIMSAMLUser(tx *storage.Connection, config *conf.GlobalConfiguration, providerID, userID uuid.UUID, aud string) error {
	sso, err := lockSAMLProvider(tx, providerID)
	if err != nil {
		return err
	}
	if sso == nil || !sso.SCIMRequired {
		return nil
	}
	if !sso.IsEnabled() {
		return ErrSAMLProvisioningRequired
	}
	user, err := lockSCIMProvisionedUser(tx, config, providerID, userID, aud)
	if err != nil {
		return err
	}
	var bound bool
	err = tx.RawQuery("SELECT EXISTS (SELECT 1 FROM identities WHERE user_id = ? AND provider = ?)", user.ID, "sso:"+providerID.String()).First(&bound)
	if err != nil {
		return err
	}
	if !bound {
		return ErrSAMLIdentityConflict
	}
	return nil
}

// lockSAMLProvider preserves legacy sessions after an ordinary provider is
// deleted. Managed providers leave a durable tombstone in the same transaction
// as deletion, so removing their policy row cannot restore legacy admission.
// The row lock serializes live-provider admission with opt-in and deletion.
func lockSAMLProvider(tx *storage.Connection, providerID uuid.UUID) (*SSOProvider, error) {
	var sso SSOProvider
	err := tx.RawQuery("SELECT * FROM sso_providers WHERE id = ? FOR SHARE", providerID).First(&sso)
	if err == nil {
		return &sso, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var managed bool
	if err := tx.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_scim_provider_tombstones WHERE sso_provider_id = ?)", providerID).First(&managed); err != nil {
		return nil, err
	}
	if managed {
		return nil, ErrSAMLProvisioningRequired
	}
	return nil, nil
}

// SAMLSessionProvider returns durable authentication provenance. Sessions made by
// older servers have no provenance row. Their identities must agree on one
// provider, including when that provider previously used another NameID.
func SAMLSessionProvider(tx *storage.Connection, sessionID, userID uuid.UUID) (*uuid.UUID, error) {
	var saved struct {
		ProviderID uuid.UUID `db:"sso_provider_id"`
	}
	err := tx.RawQuery("SELECT sso_provider_id FROM sso_scim_sessions WHERE session_id = ?", sessionID).First(&saved)
	if err == nil {
		return &saved.ProviderID, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	return LegacySAMLProvider(tx, userID)
}

// LegacySAMLProvider resolves only unambiguous pre-provenance SAML sign-ins.
func LegacySAMLProvider(tx *storage.Connection, userID uuid.UUID) (*uuid.UUID, error) {
	var providers []struct {
		Provider string `db:"provider"`
	}
	if err := tx.RawQuery(`SELECT DISTINCT provider FROM identities
		WHERE user_id = ? AND provider LIKE 'sso:%' LIMIT 2`, userID).All(&providers); err != nil {
		return nil, err
	}
	if len(providers) != 1 {
		return nil, ErrSAMLIdentityConflict
	}
	id, err := uuid.FromString(strings.TrimPrefix(providers[0].Provider, "sso:"))
	if err != nil {
		return nil, ErrSAMLIdentityConflict
	}
	return &id, nil
}

// HasSAMLAuthentication reports whether a session originated from SAML.
func HasSAMLAuthentication(session *Session) bool {
	for _, claim := range session.AMRClaims {
		if claim.GetAuthenticationMethod() == SSOSAML.String() {
			return true
		}
	}
	return false
}
