package main

import (
	"context"
	"encoding/hex"
	"net/url"
	"testing"
	"time"

	"github.com/gobuffalo/pop/v6"
	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/e2e"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

func TestSCIMSAMLProviderTombstoneMigrationBoundsLocks(t *testing.T) {
	config, err := e2e.Config()
	require.NoError(t, err)
	user, err := models.NewUser("", "migration@example.test", "", config.JWT.Aud, nil)
	require.NoError(t, err)
	namespace := "auth_policy_" + hex.EncodeToString(user.ID[:])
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
	db.Dialect.Details().Options["migration_table_name"] = "schema_migrations"
	box, err := pop.NewMigrationBox(embeddedMigrations, db.Connection)
	require.NoError(t, err)
	box.SchemaPath = ""
	previous := box.Migrator
	previous.UpMigrations.Filter(func(m pop.Migration) bool { return m.Version < "20261210110926" })
	require.NoError(t, previous.Up())
	provider := &models.SSOProvider{ID: user.ID, SCIMRequired: true, SAMLProvider: models.SAMLProvider{
		EntityID: "https://migration.example.test", MetadataXML: "<metadata />",
	}}
	require.NoError(t, db.Eager().Create(provider))

	holder, err := pgx.Connect(context.Background(), dbURL.String())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, holder.Close(context.Background())) })
	tx, err := holder.Begin(context.Background())
	require.NoError(t, err)
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	_, err = tx.Exec(context.Background(), "SET LOCAL idle_in_transaction_session_timeout = '5s'")
	require.NoError(t, err)
	_, err = tx.Exec(context.Background(), "LOCK TABLE sso_providers IN ROW EXCLUSIVE MODE")
	require.NoError(t, err)
	started := time.Now()
	err = box.Up()
	require.ErrorContains(t, err, "lock timeout")
	require.Less(t, time.Since(started), 4*time.Second)
	var partialObjects bool
	require.NoError(t, db.RawQuery(`SELECT to_regclass(current_schema() || '.sso_scim_provider_tombstones') IS NOT NULL
		OR to_regprocedure(current_schema() || '.appflowy_scim_preserve_deleted_provider()') IS NOT NULL
		OR EXISTS (SELECT 1 FROM schema_migrations WHERE version = '20261210110926')`).First(&partialObjects))
	require.False(t, partialObjects, "a blocked trigger installation must roll back its table, function and receipt")
	require.NoError(t, tx.Rollback(context.Background()))
	// MigrationBox captures one-shot file readers. A real CLI retry starts a
	// fresh runner; reusing the consumed reader would record an empty migration.
	box, err = pop.NewMigrationBox(embeddedMigrations, db.Connection)
	require.NoError(t, err)
	box.SchemaPath = ""
	require.NoError(t, box.Up(), "the follow-up migration must be retryable after contention clears")
	var lockTimeout string
	require.NoError(t, db.RawQuery("SHOW lock_timeout").First(&lockTimeout))
	require.Equal(t, "0", lockTimeout)

	// Providers opted in before this follow-up migration retain revocation policy.
	require.NoError(t, db.RawQuery("DELETE FROM sso_providers WHERE id=?", provider.ID).Exec())
	var tombstone bool
	require.NoError(t, db.RawQuery("SELECT EXISTS (SELECT 1 FROM sso_scim_provider_tombstones WHERE sso_provider_id=?)", provider.ID).First(&tombstone))
	require.True(t, tombstone)
}
