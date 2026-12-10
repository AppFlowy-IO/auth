package models

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/storage"
)

func TestSCIMSAMLDeletedProviderPreservesOnlyLegacyAdmission(t *testing.T) {
	for _, policy := range []struct {
		name       string
		managed    bool
		disconnect bool
	}{
		{name: "never managed"},
		{name: "managed", managed: true},
		{name: "managed with last connection removed", managed: true, disconnect: true},
	} {
		t.Run(policy.name, func(t *testing.T) {
			f := newSCIMSAMLFixture(t, policy.managed)
			if policy.disconnect {
				require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_connection(?, NULL, false)", f.connectionID).Exec())
			}
			require.NoError(t, f.db.RawQuery("DELETE FROM sso_providers WHERE id=?", f.sso.ID).Exec())
			var tombstone bool
			require.NoError(t, f.db.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_scim_provider_tombstones WHERE sso_provider_id=?)", f.sso.ID).First(&tombstone))
			require.Equal(t, policy.managed, tombstone)

			// A pending callback must not fall back to JIT after managed deletion.
			result, linkingErr := f.decide("alice@example.test", "pending-subject", false)
			tokenErr := f.db.Transaction(func(tx *storage.Connection) error {
				return LockSCIMSAMLUser(tx, f.config, f.sso.ID, f.user.ID, f.user.Aud)
			})
			if policy.managed {
				require.ErrorIs(t, linkingErr, ErrSAMLProvisioningRequired)
				require.ErrorIs(t, tokenErr, ErrSAMLProvisioningRequired)
			} else {
				require.NoError(t, linkingErr)
				require.Equal(t, CreateAccount, result.Decision, "preserve the legacy linking decision")
				require.NoError(t, tokenErr)
			}
		})
	}
}

func TestSCIMSAMLProviderDeletionPolicyRollsBackAtomically(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	rollback := errors.New("roll back provider deletion")
	err := f.db.Transaction(func(tx *storage.Connection) error {
		if err := tx.RawQuery("DELETE FROM sso_providers WHERE id=?", f.sso.ID).Exec(); err != nil {
			return err
		}
		var tombstone bool
		require.NoError(t, tx.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_scim_provider_tombstones WHERE sso_provider_id=?)", f.sso.ID).First(&tombstone))
		require.True(t, tombstone, "deletion must write the policy in the same transaction")
		return rollback
	})
	require.ErrorIs(t, err, rollback)
	var providerExists, tombstone bool
	require.NoError(t, f.db.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_providers WHERE id=?)", f.sso.ID).First(&providerExists))
	require.True(t, providerExists)
	require.NoError(t, f.db.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_scim_provider_tombstones WHERE sso_provider_id=?)", f.sso.ID).First(&tombstone))
	require.False(t, tombstone, "a rolled-back deletion must not leave a policy tombstone")
	result, err := f.decide("alice@example.test", "person", false)
	require.NoError(t, err)
	require.Equal(t, LinkAccount, result.Decision)
}

func TestSCIMSAMLProviderDeletionSerializesWithAdmission(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	_, err := f.decide("alice@example.test", "person", true)
	require.NoError(t, err)
	require.NoError(t, f.db.Transaction(func(tx *storage.Connection) error {
		if err := LockSCIMSAMLUser(tx, f.config, f.sso.ID, f.user.ID, f.user.Aud); err != nil {
			return err
		}
		// A separate transaction cannot delete the provider while tokens are
		// being issued under its policy. Bound the attempt without timing sleeps.
		deleteErr := f.db.Transaction(func(deleting *storage.Connection) error {
			if err := deleting.RawQuery("SET LOCAL lock_timeout = '100ms'").Exec(); err != nil {
				return err
			}
			return deleting.RawQuery("DELETE FROM sso_providers WHERE id=?", f.sso.ID).Exec()
		})
		require.ErrorContains(t, deleteErr, "lock timeout")
		return nil
	}))
	require.NoError(t, f.db.RawQuery("DELETE FROM sso_providers WHERE id=?", f.sso.ID).Exec())
	err = f.db.Transaction(func(tx *storage.Connection) error {
		return LockSCIMSAMLUser(tx, f.config, f.sso.ID, f.user.ID, f.user.Aud)
	})
	require.ErrorIs(t, err, ErrSAMLProvisioningRequired, "the next admission must see committed revocation")
}
