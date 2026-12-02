package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gobuffalo/pop/v6"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api"
	"github.com/supabase/auth/internal/e2e"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

func TestLegacyPasswordAccountUpgrade(t *testing.T) {
	const email = "legacy@example.com"
	const password = "legacy-account-password"
	config, err := e2e.Config()
	require.NoError(t, err)
	user, err := models.NewUser("", email, password, config.JWT.Aud, nil)
	require.NoError(t, err)

	namespace := "auth_upgrade_" + hex.EncodeToString(user.ID[:])
	config.DB.Namespace = namespace
	dbURL, err := url.Parse(config.DB.URL)
	require.NoError(t, err)
	query := dbURL.Query()
	query.Set("search_path", namespace)
	dbURL.RawQuery = query.Encode()
	config.DB.URL = dbURL.String()

	db, err := storage.Dial(config)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	quotedSchema := pgx.Identifier{namespace}.Sanitize()
	require.NoError(t, db.RawQuery("CREATE SCHEMA "+quotedSchema).Exec())
	t.Cleanup(func() { require.NoError(t, db.RawQuery("DROP SCHEMA "+quotedSchema+" CASCADE").Exec()) })

	db.Dialect.Details().Options["Namespace"] = namespace
	box, err := pop.NewMigrationBox(embeddedMigrations, db.Connection)
	require.NoError(t, err)
	box.SchemaPath = ""
	beforePasswordFlag := box.Migrator
	beforePasswordFlag.UpMigrations.Filter(func(m pop.Migration) bool { return m.Version < "20251107000000" })
	require.NoError(t, beforePasswordFlag.Up())

	// A row from the previous schema has no password-provenance column.
	var flagExists bool
	require.NoError(t, db.RawQuery(`SELECT EXISTS (SELECT 1 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'is_non_default_password')`).First(&flagExists))
	require.False(t, flagExists)
	user.Role = config.JWT.DefaultGroupName
	require.NoError(t, db.Create(user, "is_non_default_password"))
	require.NoError(t, user.Confirm(db))
	identity, err := models.NewIdentity(user, "email", map[string]interface{}{"sub": user.ID.String(), "email": email})
	require.NoError(t, err)
	require.NoError(t, db.Create(identity))

	require.NoError(t, box.Up())
	var chosenPassword bool
	require.NoError(t, db.RawQuery("SELECT is_non_default_password FROM users WHERE id = ?", user.ID).First(&chosenPassword))
	require.False(t, chosenPassword)
	upgraded, err := models.FindUserByEmailAndAudience(db, email, user.Aud)
	require.NoError(t, err)
	require.Equal(t, user.ID, upgraded.ID)
	require.Equal(t, user.EncryptedPassword, upgraded.EncryptedPassword)

	var body bytes.Buffer
	require.NoError(t, json.NewEncoder(&body).Encode(map[string]string{"email": email, "password": password}))
	req := httptest.NewRequest(http.MethodPost, "/token?grant_type=password", &body)
	req.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	api.NewAPI(config, db).ServeHTTP(recorder, req)
	require.Equal(t, http.StatusOK, recorder.Code, recorder.Body.String())
	var session api.AccessTokenResponse
	require.NoError(t, json.NewDecoder(recorder.Body).Decode(&session))
	require.NotEmpty(t, session.Token)
	require.NotNil(t, session.User)
	require.Equal(t, user.ID, session.User.ID)
}
