package models

import (
	"testing"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/storage"
)

const newSCIMEmail = "alice.renamed@new.example.test"

func (f *scimSAMLFixture) renameEmail(db *storage.Connection, next string) error {
	return db.RawQuery(`SELECT appflowy_scim_rename_email(?, ?, ARRAY[?::uuid], ?, ?, ?)`,
		f.user.ID, f.connectionID, f.resourceID, f.user.Role, f.user.GetEmail(), next).Exec()
}

func (f *scimSAMLFixture) checkEmail(email string) {
	f.t.Helper()
	var matches bool
	err := f.db.RawQuery(`SELECT EXISTS(
        SELECT FROM users u JOIN identities i ON u.id=i.user_id JOIN sso_scim_users s ON s.user_id=u.id
        WHERE u.id=? AND i.provider='email' AND i.provider_id=u.id::text
          AND s.resource_id=? AND u.email=? AND i.email=u.email AND s.provisioned_email=u.email AND s.eligible)`,
		f.user.ID, f.resourceID, email).First(&matches)
	require.NoError(f.t, err)
	require.True(f.t, matches)
}

func TestSCIMRenameKeepsSAMLSubjectAndAccount(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	_, err := f.decide(f.user.GetEmail(), "stable-subject", true)
	require.NoError(t, err)
	require.NoError(t, f.renameEmail(f.db, newSCIMEmail))
	f.checkEmail(newSCIMEmail)
	linked, err := f.decide(newSCIMEmail, "stable-subject", false)
	require.NoError(t, err)
	require.Equal(t, AccountExists, linked.Decision)
	require.Equal(t, f.user.ID, linked.User.ID)
	_, err = f.decide(f.user.GetEmail(), "stable-subject", false)
	require.Error(t, err)
	require.Error(t, f.renameEmail(f.db, "stale@example.test"))
	f.checkEmail(newSCIMEmail)
}

func TestSCIMRenameRollsBackWithCaller(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	err := f.db.Transaction(func(tx *storage.Connection) error {
		require.NoError(t, f.renameEmail(tx, newSCIMEmail))
		return ErrSAMLIdentityConflict
	})
	require.ErrorIs(t, err, ErrSAMLIdentityConflict)
	f.checkEmail(f.user.GetEmail())
}

func TestSCIMRenameRefusesConflictsAndUncoveredBindings(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	f.createUser("other@example.test", true)
	require.Error(t, f.renameEmail(f.db, "other@example.test"))
	f.checkEmail(f.user.GetEmail())
	conn, resource := uuid.Must(uuid.NewV4()), uuid.Must(uuid.NewV4())
	require.NoError(t, f.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, true)", conn, resource, f.user.ID, f.user.GetEmail()).Exec())
	require.Error(t, f.renameEmail(f.db, newSCIMEmail))
	f.checkEmail(f.user.GetEmail())
	require.NoError(t, f.db.RawQuery(`SELECT appflowy_scim_rename_email(?, ?, ARRAY[?::uuid,?::uuid], ?, ?, ?)`,
		f.user.ID, f.connectionID, f.resourceID, resource, f.user.Role, f.user.GetEmail(), newSCIMEmail).Exec())
	f.checkEmail(newSCIMEmail)
	var count int
	require.NoError(t, f.db.RawQuery("SELECT count(*) FROM sso_scim_users WHERE user_id=? AND provisioned_email=?", f.user.ID, newSCIMEmail).First(&count))
	require.Equal(t, 2, count)
}

func TestSCIMRenameRefusesProtectedAndInactive(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	for _, column := range []string{"is_super_admin=true", "is_anonymous=true", "email_change='pending@example.test'", "deleted_at=now()", "banned_until=now()+interval '1 day'", "role='admin'", "raw_app_meta_data='{\"is_system_admin\":true}'"} {
		t.Run(column, func(t *testing.T) {
			err := f.db.Transaction(func(tx *storage.Connection) error {
				require.NoError(t, tx.RawQuery("UPDATE users SET "+column+" WHERE id=?", f.user.ID).Exec())
				require.Error(t, f.renameEmail(tx, newSCIMEmail))
				return ErrSAMLIdentityConflict
			})
			require.ErrorIs(t, err, ErrSAMLIdentityConflict)
			f.checkEmail(f.user.GetEmail())
		})
	}
	f.binding(false)
	require.Error(t, f.renameEmail(f.db, newSCIMEmail))
}

func TestSCIMRenameInvalidatesOnlyAffectedLoginState(t *testing.T) {
	f := newSCIMSAMLFixture(t, false)
	f.binding(true)
	other := f.createUser("other@example.test", false)
	for _, user := range []*User{f.user, other} {
		require.NoError(t, f.db.RawQuery("INSERT INTO sessions(id,user_id) VALUES(?, ?)", uuid.Must(uuid.NewV4()), user.ID).Exec())
		require.NoError(t, CreateOneTimeToken(f.db, user.ID, user.GetEmail(), uuid.Must(uuid.NewV4()).String(), RecoveryToken))
	}
	require.NoError(t, f.renameEmail(f.db, newSCIMEmail))
	f.checkEmail(newSCIMEmail)
	for _, user := range []*User{f.user, other} {
		var count int
		require.NoError(t, f.db.RawQuery("SELECT (SELECT count(*) FROM sessions WHERE user_id=?) + (SELECT count(*) FROM one_time_tokens WHERE user_id=?)", user.ID, user.ID).First(&count))
		if user == other {
			require.Equal(t, 2, count)
		} else {
			require.Zero(t, count)
		}
	}
}

func TestSCIMRenameRejectsIndependentIdentity(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	identity, err := NewIdentity(f.user, "google", map[string]interface{}{"sub": "another-subject", "email": f.user.GetEmail()})
	require.NoError(t, err)
	require.NoError(t, f.db.Create(identity))
	require.Error(t, f.renameEmail(f.db, newSCIMEmail))
	f.checkEmail(f.user.GetEmail())
}

func TestSCIMRenameFencesStaleLocalEmailEdits(t *testing.T) {
	f := newSCIMSAMLFixture(t, true)
	current, err := f.user.LockCurrentEmail(f.db)
	require.NoError(t, err)
	require.True(t, current)
	require.NoError(t, f.renameEmail(f.db, newSCIMEmail))
	current, err = f.user.LockCurrentEmail(f.db)
	require.NoError(t, err)
	require.False(t, current)
	refreshed, err := FindUserByID(f.db, f.user.ID)
	require.NoError(t, err)
	current, err = refreshed.LockCurrentEmail(f.db)
	require.NoError(t, err)
	require.True(t, current)
}
