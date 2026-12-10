package api

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
)

func TestAdminDeleteContentionClassification(t *testing.T) {
	for _, code := range []string{"55P03", "40P01", "40001", "23503", "57014"} {
		t.Run(code, func(t *testing.T) {
			cause := &pgconn.PgError{Code: code, Message: "private database diagnostic"}
			wrapped := apierrors.NewInternalServerError("Database error deleting user").WithInternalError(fmt.Errorf("delete cascade: %w", cause))
			require.Equal(t, code == "55P03" || code == "40P01" || code == "40001", isRetryableAdminDeleteError(wrapped))
		})
	}
	require.False(t, isRetryableAdminDeleteError(apierrors.NewInternalServerError("no database cause")))
	require.False(t, isRetryableAdminDeleteError(fmt.Errorf("55P03 is text, not a SQLSTATE")))
}

func (ts *AdminTestSuite) TestAdminUserDeleteContentionRollsBackAndCanRetry() {
	t := ts.T()
	u, err := models.NewUser("12345678", "delete-busy@example.test", "secret", ts.Config.JWT.Aud, nil)
	require.NoError(t, err)
	require.NoError(t, ts.API.db.Create(u))
	// Exercise the real HTTP error wrappers and transaction rollback, rather
	// than checking only a standalone PostgreSQL error classifier.
	require.NoError(t, ts.API.db.RawQuery(`
		CREATE FUNCTION auth.appflowy_test_delete_busy() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION USING ERRCODE='55P03', MESSAGE='private-resource-id: SQL lock diagnostic'; END $$;
		CREATE TRIGGER appflowy_test_delete_busy BEFORE DELETE ON auth.users
		FOR EACH ROW EXECUTE FUNCTION auth.appflowy_test_delete_busy();
	`).Exec())
	t.Cleanup(func() {
		require.NoError(t, ts.API.db.RawQuery(`
			DROP TRIGGER IF EXISTS appflowy_test_delete_busy ON auth.users;
			DROP FUNCTION IF EXISTS auth.appflowy_test_delete_busy();
		`).Exec())
	})
	request := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodDelete, "/admin/users/"+u.ID.String(), nil)
		r.Header.Set("Authorization", "Bearer "+ts.token)
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, r)
		return w
	}
	var auditBefore int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM audit_log_entries").First(&auditBefore))
	busy := request()
	require.Equal(t, http.StatusServiceUnavailable, busy.Code, busy.Body.String())
	require.Equal(t, "1", busy.Header().Get("Retry-After"))
	require.NotContains(t, busy.Body.String(), "private-resource-id")
	require.NotContains(t, busy.Body.String(), "SQL lock diagnostic")
	_, err = models.FindUserByID(ts.API.db, u.ID)
	require.NoError(t, err, "the failed delete must leave the account intact")
	var auditAfter int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM audit_log_entries").First(&auditAfter))
	require.Equal(t, auditBefore, auditAfter, "a failed deletion must not commit its success audit entry")
	require.NoError(t, ts.API.db.RawQuery("DROP TRIGGER appflowy_test_delete_busy ON auth.users").Exec())
	completed := request()
	require.Equal(t, http.StatusOK, completed.Code, completed.Body.String())
	_, err = models.FindUserByID(ts.API.db, u.ID)
	require.Error(t, err, "retry must perform the actual account deletion")
}
