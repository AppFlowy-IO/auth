package models

import (
	"fmt"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/conf"
	"github.com/supabase/auth/internal/storage"
	storagetest "github.com/supabase/auth/internal/storage/test"
)

type scimSAMLFixture struct {
	t            *testing.T
	db           *storage.Connection
	config       *conf.GlobalConfiguration
	sso          *SSOProvider
	connectionID uuid.UUID
	resourceID   uuid.UUID
	user         *User
}

func newSCIMSAMLFixture(t *testing.T, trusted bool) *scimSAMLFixture {
	t.Helper()
	config, err := conf.LoadGlobal(modelsTestConfig)
	require.NoError(t, err)
	db, err := storagetest.SetupDBConnection(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	require.NoError(t, TruncateAll(db))
	f := &scimSAMLFixture{t: t, db: db, config: config, connectionID: uuid.Must(uuid.NewV4()), resourceID: uuid.Must(uuid.NewV4())}
	f.sso = &SSOProvider{ID: uuid.Must(uuid.NewV4()), SAMLProvider: SAMLProvider{
		EntityID: "https://idp.example.test/" + uuid.Must(uuid.NewV4()).String(), MetadataXML: "<metadata />",
	}}
	require.NoError(t, db.Eager().Create(f.sso))
	f.user = f.createUser("alice@example.test", false)
	if trusted {
		require.NoError(t, db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", f.connectionID, f.sso.ID).Exec())
		f.binding(true)
	}
	return f
}

func (f *scimSAMLFixture) createUser(email string, sso bool) *User {
	f.t.Helper()
	user, err := NewUser("", email, "", f.config.JWT.Aud, nil)
	require.NoError(f.t, err)
	user.Role = f.config.JWT.DefaultGroupName
	user.IsSSOUser = sso
	require.NoError(f.t, f.db.Create(user))
	require.NoError(f.t, user.Confirm(f.db))
	if !sso {
		identity, err := NewIdentity(user, "email", map[string]interface{}{"sub": user.ID.String(), "email": email})
		require.NoError(f.t, err)
		require.NoError(f.t, f.db.Create(identity))
	}
	return user
}

func (f *scimSAMLFixture) binding(eligible bool) {
	f.t.Helper()
	require.NoError(f.t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, ?)", f.connectionID, f.resourceID, f.user.ID, f.user.GetEmail(), eligible).Exec())
}

func (f *scimSAMLFixture) decide(email, subject string, attach bool) (AccountLinkingResult, error) {
	var result AccountLinkingResult
	err := f.db.Transaction(func(tx *storage.Connection) error {
		var err error
		result, err = DetermineAccountLinking(tx, f.config, []provider.Email{{Email: email, Verified: true, Primary: true}}, f.config.JWT.Aud, "sso:"+f.sso.ID.String(), subject)
		if err != nil {
			return err
		}
		if attach && result.Decision == LinkAccount {
			identity, err := NewIdentity(result.User, "sso:"+f.sso.ID.String(), map[string]interface{}{"sub": subject, "email": email})
			if err != nil {
				return err
			}
			return tx.Create(identity)
		}
		return nil
	})
	return result, err
}

func TestSCIMSAMLLinksCanonicalAccountAndRetainsSubject(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	beforePassword := f.user.EncryptedPassword
	result, err := f.decide(" Alice@Example.Test ", "okta-person-1", true)
	require.NoError(t, err)
	require.Equal(t, LinkAccount, result.Decision)
	require.Equal(t, f.user.ID, result.User.ID)
	result, err = f.decide("alice@example.test", "okta-person-1", false)
	require.NoError(t, err)
	require.Equal(t, AccountExists, result.Decision)
	require.Equal(t, f.user.ID, result.User.ID)
	var users int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM users").First(&users))
	require.Equal(t, 1, users)
	current, err := FindUserByID(f.db, f.user.ID)
	require.NoError(t, err)
	require.Equal(t, beforePassword, current.EncryptedPassword)
	_, err = f.decide("alice@example.test", "different-okta-person", false)
	require.ErrorIs(t, err, ErrSAMLIdentityConflict)
	_, err = f.decide("changed@example.test", "okta-person-1", false)
	require.ErrorIs(t, err, ErrSAMLIdentityConflict)
}

func TestSCIMSAMLRequiresScopedCompletedProvisioning(t *testing.T) {
	f := newSCIMSAMLFixture(t, false)
	result, err := f.decide("alice@example.test", "person", false)
	require.NoError(t, err)
	require.Equal(t, CreateAccount, result.Decision, "legacy SAML isolation remains the default")
	require.NoError(t, f.db.RawQuery("UPDATE sso_providers SET scim_required=true WHERE id=?", f.sso.ID).Exec())
	f.binding(true) // Facts without explicit provider trust grant nothing.
	_, err = f.decide("alice@example.test", "person", false)
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", f.connectionID, f.sso.ID).Exec())
	f.binding(false) // Pending seat, incomplete provisioning, and deactivation use the same fail-closed fact.
	_, err = f.decide("alice@example.test", "person", false)
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
	f.binding(true)
	_, err = f.decide("unprovisioned@example.test", "person", false)
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
	result, err = f.decide("alice@example.test", "person", false)
	require.NoError(t, err)
	require.Equal(t, LinkAccount, result.Decision)
}

func TestSCIMSAMLMultipleWorkspacesAndStickyTrust(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	_, err := f.decide("alice@example.test", "person", true)
	require.NoError(t, err)
	secondConnection, secondResource := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", secondConnection, f.sso.ID).Exec())
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, true)", secondConnection, secondResource, f.user.ID, f.user.GetEmail()).Exec())
	f.binding(false)
	result, err := f.decide("alice@example.test", "person", false)
	require.NoError(t, err)
	require.Equal(t, AccountExists, result.Decision, "another trusted workspace still permits login")
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, NULL, false)", secondConnection).Exec())
	_, err = f.decide("alice@example.test", "person", false)
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, NULL, false)", f.connectionID).Exec())
	var required bool
	require.NoError(t, f.db.RawQuery("SELECT scim_required FROM sso_providers WHERE id=?", f.sso.ID).First(&required))
	require.True(t, required)
	_, err = f.decide("new@example.test", "new-person", false)
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired, "unlinking the last connection must not restore JIT")
}

func TestSCIMSAMLConflictingAndProtectedAccountsFailClosed(t *testing.T) {
	t.Run("ambiguous same email", func(t *testing.T) {
		f := newSCIMSAMLFixture(t, true)
		other := f.createUser("alice@example.test", true)
		conn, res := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
		require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", conn, f.sso.ID).Exec())
		require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, true)", conn, res, other.ID, other.GetEmail()).Exec())
		_, err := f.decide("alice@example.test", "person", false)
		require.ErrorIs(t, err, ErrSAMLIdentityConflict)
	})
	for _, test := range []struct {
		name, sql string
		expected  error
	}{
		{"banned", "UPDATE users SET banned_until=now()+interval '1 hour' WHERE id=?", ErrSAMLProvisionedUserBanned},
		{"deleted", "UPDATE users SET deleted_at=now() WHERE id=?", ErrSAMLIdentityConflict},
		{"system administrator", `UPDATE users SET raw_app_meta_data='{"is_system_admin":true}' WHERE id=?`, ErrSAMLIdentityConflict},
		{"legacy administrator flag", `UPDATE users SET raw_app_meta_data='{"is_system_admin":"true"}' WHERE id=?`, ErrSAMLIdentityConflict},
		{"auth administrator", "UPDATE users SET role='admin' WHERE id=?", ErrSAMLIdentityConflict},
		{"super administrator", "UPDATE users SET is_super_admin=true WHERE id=?", ErrSAMLIdentityConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newSCIMSAMLFixture(t, true)
			require.NoError(t, f.db.RawQuery(test.sql, f.user.ID).Exec())
			_, err := f.decide("alice@example.test", "person", false)
			require.ErrorIs(t, err, test.expected)
		})
	}
}

func TestSCIMSAMLBindingBatchIsAtomicAndImmutable(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	other := f.createUser("bob@example.test", false)
	resource := uuid.Must(uuid.NewV4())
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ' Alice@Example.Test ', true)", f.connectionID, f.resourceID, f.user.ID).Exec())
	var proof string
	require.NoError(t, f.db.RawQuery("SELECT provisioned_email FROM sso_scim_users WHERE connection_id=? AND resource_id=?", f.connectionID, f.resourceID).First(&proof))
	require.Equal(t, "alice@example.test", proof)
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_bindings(?, ARRAY[?::uuid,?::uuid], ARRAY[?::uuid,?::uuid], ARRAY['alice@example.test','bob@example.test'], ARRAY[false,true])", f.connectionID, f.resourceID, resource, f.user.ID, other.ID).Exec())
	var count int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM sso_scim_users WHERE connection_id=?", f.connectionID).First(&count))
	require.Equal(t, 2, count)
	queries := []string{
		"SELECT appflowy_scim_set_user_binding('" + f.connectionID.String() + "','" + f.resourceID.String() + "','" + f.user.ID.String() + "','   ',true)",
		"SELECT appflowy_scim_set_user_bindings('" + f.connectionID.String() + "',ARRAY['" + f.resourceID.String() + "'::uuid],ARRAY['" + f.user.ID.String() + "'::uuid],ARRAY[NULL]::text[],ARRAY[true])",
		"SELECT appflowy_scim_set_user_bindings('" + f.connectionID.String() + "', ARRAY[]::uuid[], ARRAY['" + f.user.ID.String() + "'::uuid], ARRAY[]::text[], ARRAY[]::boolean[])",
		"SELECT appflowy_scim_set_user_binding('" + f.connectionID.String() + "','" + f.resourceID.String() + "','" + other.ID.String() + "','bob@example.test',true)",
		"SELECT appflowy_scim_set_user_bindings('" + f.connectionID.String() + "', ARRAY['" + resource.String() + "'::uuid,'" + resource.String() + "'::uuid], ARRAY['" + f.user.ID.String() + "'::uuid,'" + other.ID.String() + "'::uuid], ARRAY['alice@example.test','bob@example.test'], ARRAY[true,true])",
		"SELECT appflowy_scim_set_user_bindings('" + f.connectionID.String() + "', ARRAY[NULL]::uuid[], ARRAY['" + f.user.ID.String() + "'::uuid], ARRAY['alice@example.test'], ARRAY[true])",
	}
	for _, query := range queries {
		require.Error(t, f.db.RawQuery(query).Exec())
	}
	var eligible bool
	require.NoError(t, f.db.RawQuery("SELECT eligible FROM sso_scim_users WHERE connection_id=? AND user_id=?", f.connectionID, f.user.ID).First(&eligible))
	require.False(t, eligible, "a rejected replacement must not change the prior binding")
	missingUser, missingResource := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	require.Error(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, 'missing@example.test', true)", f.connectionID, missingResource, missingUser).Exec())
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_bindings(?, ARRAY[?::uuid,?::uuid], ARRAY[?::uuid,?::uuid], ARRAY['bob@example.test','missing@example.test'], ARRAY[false,false])", f.connectionID, resource, missingResource, other.ID, missingUser).Exec())
	require.NoError(t, f.db.RawQuery("SELECT eligible FROM sso_scim_users WHERE connection_id=? AND user_id=?", f.connectionID, other.ID).First(&eligible))
	require.False(t, eligible, "a missing ineligible account must not roll back offboarding another user")
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_bindings(?, ARRAY[]::uuid[], ARRAY[]::uuid[], ARRAY[]::text[], ARRAY[]::boolean[])", f.connectionID).Exec())
}

func TestSCIMSAMLCommittedDeactivationWinsPendingFirstLogin(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	started, done := make(chan struct{}), make(chan error, 1)
	err := f.db.Transaction(func(tx *storage.Connection) error {
		// The provisioning writer owns the canonical-user fence first.
		if err := tx.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, 'alice@example.test', false)", f.connectionID, f.resourceID, f.user.ID).Exec(); err != nil {
			return err
		}
		go func() { close(started); _, err := f.decide("alice@example.test", "person", true); done <- err }()
		<-started
		select {
		case err := <-done:
			return fmt.Errorf("login escaped the deactivation fence: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		return nil
	})
	require.NoError(t, err)
	select {
	case err := <-done:
		require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
	case <-time.After(3 * time.Second):
		t.Fatal("login did not resume after deactivation committed")
	}
	var count int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM identities WHERE provider=?", "sso:"+f.sso.ID.String()).First(&count))
	require.Zero(t, count)
}

func TestSCIMSAMLConcurrentFirstLoginsAttachOneIdentity(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	start := make(chan struct{})
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func() { <-start; _, err := f.decide("alice@example.test", "same-okta-person", true); done <- err }()
	}
	close(start)
	for i := 0; i < 2; i++ {
		select {
		case err := <-done:
			require.NoError(t, err)
		case <-time.After(3 * time.Second):
			t.Fatal("concurrent first login did not finish")
		}
	}
	var users, identities int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM users").First(&users))
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM identities WHERE provider=?", "sso:"+f.sso.ID.String()).First(&identities))
	require.Equal(t, 1, users)
	require.Equal(t, 1, identities)
}

func TestSCIMSAMLUnverifiedOrForeignAudienceCannotLink(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	for _, test := range []struct {
		name, audience string
		verified       bool
	}{
		{"unverified", f.config.JWT.Aud, false}, {"foreign audience", "another-audience", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := f.db.Transaction(func(tx *storage.Connection) error {
				_, err := DetermineAccountLinking(tx, f.config, []provider.Email{{Email: "alice@example.test", Verified: test.verified, Primary: true}}, test.audience, "sso:"+f.sso.ID.String(), "person")
				return err
			})
			require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
		})
	}
}

func TestSCIMSAMLRepairPreservesCanonicalAccountAndRetiresOnlyOrphan(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	orphan := f.createUser("alice@example.test", true)
	identity, err := NewIdentity(orphan, "sso:"+f.sso.ID.String(), map[string]interface{}{"sub": "okta-person", "email": "alice@example.test"})
	require.NoError(t, err)
	require.NoError(t, f.db.Create(identity))
	token, err := GrantAuthenticatedUser(f.db, orphan, GrantParams{})
	require.NoError(t, err)
	for attempt := 0; attempt < 2; attempt++ {
		require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_repair_saml_identity(?, ?, ?)", f.sso.ID, f.user.ID, orphan.ID).Exec())
	}
	moved, err := FindIdentityByIdAndProvider(f.db, "okta-person", "sso:"+f.sso.ID.String())
	require.NoError(t, err)
	require.Equal(t, f.user.ID, moved.UserID)
	var count int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM sessions WHERE id=?", token.SessionId).First(&count))
	require.Zero(t, count)
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM refresh_tokens WHERE user_id=?", orphan.ID.String()).First(&count))
	require.Zero(t, count)
	var retired bool
	require.NoError(t, f.db.RawQuery("SELECT deleted_at IS NOT NULL AND banned_until='infinity' FROM users WHERE id=?", orphan.ID).First(&retired))
	require.True(t, retired)
	result, err := f.decide("alice@example.test", "okta-person", false)
	require.NoError(t, err)
	require.Equal(t, AccountExists, result.Decision)
	require.Equal(t, f.user.ID, result.User.ID)
}

func TestSCIMSAMLRepairRefusesOrphanWithOtherCredentials(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	orphan := f.createUser("alice@example.test", true)
	for _, name := range []string{"sso:" + f.sso.ID.String(), "email"} {
		identity, err := NewIdentity(orphan, name, map[string]interface{}{"sub": "person-" + name, "email": "alice@example.test"})
		require.NoError(t, err)
		require.NoError(t, f.db.Create(identity))
	}
	require.Error(t, f.db.RawQuery("SELECT appflowy_scim_repair_saml_identity(?, ?, ?)", f.sso.ID, f.user.ID, orphan.ID).Exec())
	var count int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM identities WHERE user_id=?", orphan.ID).First(&count))
	require.Equal(t, 2, count)
}

// Directory identity is immutable even when Auth's independent email-change
// workflow has completed before Cloud observes it.
func TestSCIMSAMLEmailChangeCannotReuseProvisioningProof(t *testing.T) {
	for _, attached := range []bool{false, true} {
		t.Run(fmt.Sprintf("existing_identity_%t", attached), func(t *testing.T) {
			f := newSCIMSAMLFixture(t, true)
			if attached {
				_, err := f.decide("alice@example.test", "person", true)
				require.NoError(t, err)
			}
			require.NoError(t, f.db.RawQuery("UPDATE users SET email='changed@example.test' WHERE id=?", f.user.ID).Exec())
			_, err := f.decide("changed@example.test", "person", false)
			require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
			err = f.db.Transaction(func(tx *storage.Connection) error {
				return LockSCIMSAMLUser(tx, f.config, f.sso.ID, f.user.ID, f.config.JWT.Aud)
			})
			require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
			// A new projection cannot silently replace the directory proof.
			require.Error(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, 'changed@example.test', true)", f.connectionID, f.resourceID, f.user.ID).Exec())
			require.NoError(t, f.db.RawQuery("UPDATE users SET email='ALICE@EXAMPLE.TEST' WHERE id=?", f.user.ID).Exec())
			_, err = f.decide("alice@example.test", "person", true)
			require.NoError(t, err, "normalization preserves the original directory identity")
		})
	}
}

func TestSCIMSAMLTerminalDeletionAllowsReprovisioningRetainedAccount(t *testing.T) {
	for _, trusted := range []bool{false, true} {
		t.Run(fmt.Sprintf("trusted_%t", trusted), func(t *testing.T) {
			f := newSCIMSAMLFixture(t, trusted)
			f.binding(true)
			var sessionID uuid.UUID
			if trusted {
				_, err := f.decide("alice@example.test", "person", true)
				require.NoError(t, err)
				session, err := NewSession(f.user.ID, nil)
				require.NoError(t, err)
				require.NoError(t, f.db.Create(session))
				sessionID = session.ID
				require.NoError(t, f.db.RawQuery("INSERT INTO sso_scim_sessions(session_id,sso_provider_id) VALUES (?,?)", sessionID, f.sso.ID).Exec())
			}
			// Deleting the same resource repeatedly is harmless, and unrelated
			// resource IDs cannot revoke the canonical account's actual proof.
			require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_delete_user_binding(?, ?)", f.connectionID, uuid.Must(uuid.NewV4())).Exec())
			var count int
			require.NoError(t, f.db.RawQuery("SELECT count(*) FROM sso_scim_users WHERE connection_id=?", f.connectionID).First(&count))
			require.Equal(t, 1, count)
			for attempt := 0; attempt < 2; attempt++ {
				require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_delete_user_binding(?, ?)", f.connectionID, f.resourceID).Exec())
			}
			require.NoError(t, f.db.RawQuery("SELECT count(*) FROM sso_scim_users WHERE connection_id=?", f.connectionID).First(&count))
			require.Zero(t, count)
			if trusted {
				_, err := f.decide("alice@example.test", "person", false)
				require.ErrorIs(t, err, ErrSAMLProvisioningRequired)
				var required bool
				require.NoError(t, f.db.RawQuery("SELECT scim_required FROM sso_providers WHERE id=?", f.sso.ID).First(&required))
				require.True(t, required, "terminal deletion must not restore JIT")
				savedProvider, err := SAMLSessionProvider(f.db, sessionID, f.user.ID)
				require.NoError(t, err)
				require.Equal(t, f.sso.ID, *savedProvider, "terminal deletion must preserve session provenance")
			}
			f.resourceID = uuid.Must(uuid.NewV4())
			f.binding(true)
			if trusted {
				result, err := f.decide("alice@example.test", "person", false)
				require.NoError(t, err)
				require.Equal(t, f.user.ID, result.User.ID)
				require.Equal(t, AccountExists, result.Decision, "reprovisioning retains the signed subject and canonical account")
			}
			require.NoError(t, f.db.RawQuery("SELECT count(*) FROM users").First(&count))
			require.Equal(t, 1, count)
		})
	}
}

func TestSCIMSAMLRepairRejectsAuthOnlyEmailChange(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	require.NoError(t, f.db.RawQuery("UPDATE users SET email='changed@example.test' WHERE id=?", f.user.ID).Exec())
	orphan := f.createUser("changed@example.test", true)
	identity, err := NewIdentity(orphan, "sso:"+f.sso.ID.String(), map[string]interface{}{"sub": "person", "email": orphan.GetEmail()})
	require.NoError(t, err)
	require.NoError(t, f.db.Create(identity))
	require.Error(t, f.db.RawQuery("SELECT appflowy_scim_repair_saml_identity(?, ?, ?)", f.sso.ID, f.user.ID, orphan.ID).Exec())
	unchanged, err := FindIdentityByIdAndProvider(f.db, "person", identity.Provider)
	require.NoError(t, err)
	require.Equal(t, orphan.ID, unchanged.UserID)
}
