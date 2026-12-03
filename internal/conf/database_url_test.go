package conf

import (
	"strings"
	"testing"

	"github.com/sirupsen/logrus"
	logrustest "github.com/sirupsen/logrus/hooks/test"
	"github.com/stretchr/testify/require"
)

func TestTranslateLegacyDatabaseURLOptions(t *testing.T) {
	const base = "postgres://supabase_auth_admin:s3cr3t%3F@db.internal:6543/postgres"

	tests := []struct {
		name string
		from string
		exp  string
		// warn lists what the warning must name; empty means no warning.
		warn []string
	}{
		// URLs without legacy options are returned as they are.
		{name: "no query", from: base, exp: base},
		{name: "unrelated options", from: base + "?search_path=auth&sslmode=disable", exp: base + "?search_path=auth&sslmode=disable"},
		{name: "v5 option only", from: base + "?default_query_exec_mode=exec", exp: base + "?default_query_exec_mode=exec"},
		{name: "odd but unrelated query", from: base + "?a=%zz&&b&=c", exp: base + "?a=%zz&&b&=c"},
		{name: "empty", from: "", exp: ""},
		{name: "not a url", from: "fake", exp: "fake"},
		{
			name: "keyword/value connection string",
			from: "host=db user=u statement_cache_mode=describe",
			exp:  "host=db user=u statement_cache_mode=describe",
		},
		{
			name: "other scheme",
			from: "mysql://u:p@db/auth?statement_cache_mode=describe",
			exp:  "mysql://u:p@db/auth?statement_cache_mode=describe",
		},
		{
			name: "legacy name inside a value",
			from: base + "?application_name=statement_cache_mode",
			exp:  base + "?application_name=statement_cache_mode",
		},

		// statement_cache_mode
		{
			name: "describe",
			from: base + "?statement_cache_mode=describe",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "describe keeps the other options untouched",
			from: base + "?search_path=auth&statement_cache_mode=describe&options=-c%20a%3Db&sslmode=disable",
			exp:  base + "?search_path=auth&options=-c%20a%3Db&sslmode=disable&default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "describe on the postgresql scheme",
			from: "postgresql://u@db/auth?statement_cache_mode=describe",
			exp:  "postgresql://u@db/auth?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "describe with statement_cache_capacity",
			from: base + "?statement_cache_capacity=0&statement_cache_mode=describe",
			exp:  base + "?statement_cache_capacity=0&default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "prepare is the default",
			from: base + "?statement_cache_mode=prepare&search_path=auth",
			exp:  base + "?search_path=auth",
			warn: []string{"statement_cache_mode", "driver default"},
		},
		{
			name: "prepare as the only option",
			from: base + "?statement_cache_mode=prepare",
			exp:  base,
			warn: []string{"statement_cache_mode", "driver default"},
		},
		{
			name: "percent-encoded name",
			from: base + "?statement%5Fcache%5Fmode=describe",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "the first occurrence counts",
			from: base + "?statement_cache_mode=describe&statement_cache_mode=prepare",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "fragment is kept",
			from: base + "?statement_cache_mode=describe#frag",
			exp:  base + "?default_query_exec_mode=cache_describe#frag",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},

		// prefer_simple_protocol
		{
			name: "simple protocol becomes cache_describe, which also avoids named statements",
			from: base + "?search_path=auth&prefer_simple_protocol=true",
			exp:  base + "?search_path=auth&default_query_exec_mode=cache_describe",
			warn: []string{"prefer_simple_protocol", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "simple protocol spelled as 1",
			from: base + "?prefer_simple_protocol=1",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"prefer_simple_protocol", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "simple protocol off is the default",
			from: base + "?prefer_simple_protocol=false&search_path=auth",
			exp:  base + "?search_path=auth",
			warn: []string{"prefer_simple_protocol", "driver default"},
		},

		// both legacy options
		{
			name: "simple protocol with the prepare cache mode still avoids named statements",
			from: base + "?statement_cache_mode=prepare&prefer_simple_protocol=true",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode and prefer_simple_protocol", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "describe with simple protocol off",
			from: base + "?prefer_simple_protocol=false&statement_cache_mode=describe",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"prefer_simple_protocol and statement_cache_mode", "default_query_exec_mode=cache_describe"},
		},

		// an explicit default_query_exec_mode wins
		{
			name: "explicit mode after the legacy option",
			from: base + "?statement_cache_mode=describe&default_query_exec_mode=exec",
			exp:  base + "?default_query_exec_mode=exec",
			warn: []string{"statement_cache_mode", "default_query_exec_mode is set"},
		},
		{
			name: "explicit mode before the legacy options",
			from: base + "?default_query_exec_mode=describe_exec&prefer_simple_protocol=true&statement_cache_mode=describe",
			exp:  base + "?default_query_exec_mode=describe_exec",
			warn: []string{"prefer_simple_protocol and statement_cache_mode", "default_query_exec_mode is set"},
		},

		// min_read_buffer_size has no v5 equivalent
		{
			name: "min_read_buffer_size is removed",
			from: base + "?min_read_buffer_size=8192&search_path=auth",
			exp:  base + "?search_path=auth",
			warn: []string{"min_read_buffer_size", "was removed"},
		},
		{
			name: "min_read_buffer_size as the only option",
			from: base + "?min_read_buffer_size=8192",
			exp:  base,
			warn: []string{"min_read_buffer_size", "was removed"},
		},
		{
			name: "min_read_buffer_size whatever its value, every occurrence",
			from: base + "?min_read_buffer_size=big&sslmode=disable&min_read_buffer_size=%zz",
			exp:  base + "?sslmode=disable",
			warn: []string{"min_read_buffer_size", "was removed"},
		},
		{
			name: "min_read_buffer_size with describe",
			from: base + "?min_read_buffer_size=8192&statement_cache_mode=describe",
			exp:  base + "?default_query_exec_mode=cache_describe",
			warn: []string{"statement_cache_mode", "default_query_exec_mode=cache_describe", "min_read_buffer_size"},
		},
		{
			name: "min_read_buffer_size with an explicit mode",
			from: base + "?default_query_exec_mode=exec&min_read_buffer_size=8192",
			exp:  base + "?default_query_exec_mode=exec",
			warn: []string{"min_read_buffer_size", "was removed"},
		},

		// statement_cache_capacity=0 leaves v5's default mode without its cache
		{
			name: "zero statement cache capacity describes every query",
			from: base + "?search_path=auth&statement_cache_capacity=0",
			exp:  base + "?search_path=auth&statement_cache_capacity=0&default_query_exec_mode=describe_exec",
			warn: []string{"statement_cache_capacity=0", "default_query_exec_mode=describe_exec"},
		},
		{
			name: "negative statement cache capacity",
			from: base + "?statement_cache_capacity=-1",
			exp:  base + "?statement_cache_capacity=-1&default_query_exec_mode=describe_exec",
			warn: []string{"statement_cache_capacity=-1", "default_query_exec_mode=describe_exec"},
		},
		{
			name: "percent-encoded zero statement cache capacity",
			from: base + "?statement_cache_capacity=%30",
			exp:  base + "?statement_cache_capacity=%30&default_query_exec_mode=describe_exec",
			warn: []string{"statement_cache_capacity=0", "default_query_exec_mode=describe_exec"},
		},
		{
			name: "like pgx v5, the last statement cache capacity counts",
			from: base + "?statement_cache_capacity=100&statement_cache_capacity=0",
			exp:  base + "?statement_cache_capacity=100&statement_cache_capacity=0&default_query_exec_mode=describe_exec",
			warn: []string{"statement_cache_capacity=0", "default_query_exec_mode=describe_exec"},
		},
		{
			name: "positive statement cache capacity",
			from: base + "?statement_cache_capacity=0&statement_cache_capacity=100",
			exp:  base + "?statement_cache_capacity=0&statement_cache_capacity=100",
		},
		{
			name: "statement cache capacity the driver will refuse",
			from: base + "?statement_cache_capacity=none",
			exp:  base + "?statement_cache_capacity=none",
		},
		{
			name: "zero statement cache capacity with an explicit mode",
			from: base + "?statement_cache_capacity=0&default_query_exec_mode=cache_describe",
			exp:  base + "?statement_cache_capacity=0&default_query_exec_mode=cache_describe",
		},
		{
			name: "zero statement cache capacity with the prepare cache mode",
			from: base + "?statement_cache_mode=prepare&statement_cache_capacity=0",
			exp:  base + "?statement_cache_capacity=0&default_query_exec_mode=describe_exec",
			warn: []string{"statement_cache_mode", "statement_cache_capacity=0", "default_query_exec_mode=describe_exec"},
		},
		{
			name: "zero statement cache capacity with simple protocol",
			from: base + "?statement_cache_capacity=0&prefer_simple_protocol=true",
			exp:  base + "?statement_cache_capacity=0&default_query_exec_mode=cache_describe",
			warn: []string{"prefer_simple_protocol", "default_query_exec_mode=cache_describe"},
		},
		{
			name: "zero statement cache capacity with min_read_buffer_size",
			from: base + "?min_read_buffer_size=8192&statement_cache_capacity=0",
			exp:  base + "?statement_cache_capacity=0&default_query_exec_mode=describe_exec",
			warn: []string{"min_read_buffer_size", "statement_cache_capacity=0", "default_query_exec_mode=describe_exec"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, warning, err := translateLegacyDatabaseURLOptions(test.from)
			require.NoError(t, err)
			require.Equal(t, test.exp, got)

			if len(test.warn) == 0 {
				require.Empty(t, warning)
			} else {
				for _, part := range test.warn {
					require.Contains(t, warning, part)
				}
			}
			require.NotContains(t, warning, "s3cr3t")
			require.NotContains(t, warning, "db.internal")

			// A translated URL has nothing left to translate.
			again, warning, err := translateLegacyDatabaseURLOptions(got)
			require.NoError(t, err)
			require.Equal(t, got, again)
			require.Empty(t, warning)
		})
	}
}

func TestTranslateLegacyDatabaseURLOptionsInvalid(t *testing.T) {
	const base = "postgres://supabase_auth_admin:s3cr3t%3F@db.internal:6543/postgres"

	tests := []struct {
		name string
		from string
		exp  string
	}{
		{name: "unknown statement cache mode", from: base + "?statement_cache_mode=s3cr3t-typo", exp: "statement_cache_mode"},
		{name: "empty statement cache mode", from: base + "?statement_cache_mode", exp: "statement_cache_mode"},
		{name: "simple protocol is not a boolean", from: base + "?prefer_simple_protocol=yes", exp: "prefer_simple_protocol"},
		{name: "value cannot be decoded", from: base + "?prefer_simple_protocol=%zz", exp: "prefer_simple_protocol"},
		{
			name: "invalid even when an explicit mode is set",
			from: base + "?default_query_exec_mode=exec&statement_cache_mode=none",
			exp:  "statement_cache_mode",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, warning, err := translateLegacyDatabaseURLOptions(test.from)
			require.Error(t, err)
			require.Empty(t, got)
			require.Empty(t, warning)
			require.Contains(t, err.Error(), test.exp)
			require.Contains(t, err.Error(), "default_query_exec_mode")
			require.NotContains(t, err.Error(), "s3cr3t")
			require.NotContains(t, err.Error(), "db.internal")
		})
	}
}

func TestDBConfigurationValidateLegacyURLOptions(t *testing.T) {
	logger := logrus.StandardLogger()
	hooks := logger.ReplaceHooks(make(logrus.LevelHooks))
	defer logger.ReplaceHooks(hooks)
	hook := logrustest.NewGlobal()

	const url = "postgres://supabase_auth_admin:s3cr3t@db.internal:6543/postgres?search_path=auth"

	// A URL without legacy options is not touched and nothing is logged.
	{
		cfg := &DBConfiguration{URL: url}
		require.NoError(t, cfg.Validate())
		require.Equal(t, url, cfg.URL)
		require.Empty(t, hook.AllEntries())
	}

	// A legacy option is translated and reported once, without the URL.
	{
		cfg := &DBConfiguration{URL: url + "&statement_cache_mode=describe"}
		require.NoError(t, cfg.Validate())
		require.Equal(t, url+"&default_query_exec_mode=cache_describe", cfg.URL)

		entries := hook.AllEntries()
		require.Len(t, entries, 1)
		require.Equal(t, logrus.WarnLevel, entries[0].Level)
		require.Contains(t, entries[0].Message, "statement_cache_mode")
		require.Contains(t, entries[0].Message, "default_query_exec_mode=cache_describe")
		require.NotContains(t, entries[0].Message, "s3cr3t")
		require.NotContains(t, entries[0].Message, "db.internal")

		// Validating the same configuration again changes and logs nothing.
		require.NoError(t, cfg.Validate())
		require.Equal(t, url+"&default_query_exec_mode=cache_describe", cfg.URL)
		require.Len(t, hook.AllEntries(), 1)
	}

	// An unusable value is refused and the URL is left as it was.
	{
		hook.Reset()
		cfg := &DBConfiguration{URL: url + "&prefer_simple_protocol=maybe"}
		err := cfg.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "prefer_simple_protocol")
		require.NotContains(t, err.Error(), "s3cr3t")
		require.Equal(t, url+"&prefer_simple_protocol=maybe", cfg.URL)
		require.Empty(t, hook.AllEntries())
	}
}

// setMinimalGlobalEnv sets the least environment LoadGlobal accepts, until the
// test ends.
func setMinimalGlobalEnv(t *testing.T, databaseURL string) {
	t.Helper()
	t.Setenv("GOTRUE_SITE_URL", "http://localhost:8080")
	t.Setenv("API_EXTERNAL_URL", "http://localhost:9999")
	t.Setenv("GOTRUE_JWT_SECRET", "secret")
	t.Setenv("GOTRUE_DB_DRIVER", "postgres")
	t.Setenv("GOTRUE_DB_DATABASE_URL", databaseURL)
}

// The server, the migrate command and the workers take the database URL from
// the loaded configuration and never from the environment directly, so loading
// is where the pgx v4 options have to be translated.
func TestLoadGlobalTranslatesLegacyDatabaseURLOptions(t *testing.T) {
	logger := logrus.StandardLogger()
	hooks := logger.ReplaceHooks(make(logrus.LevelHooks))
	defer logger.ReplaceHooks(hooks)
	hook := logrustest.NewGlobal()

	const url = "postgres://supabase_auth_admin:s3cr3t@db.internal:6543/postgres?search_path=auth"

	// what a deployment behind a transaction pooler typically had
	setMinimalGlobalEnv(t, url+"&prefer_simple_protocol=true&min_read_buffer_size=8192")

	loaders := []struct {
		name string
		load func() (*GlobalConfiguration, error)
	}{
		{name: "LoadGlobal", load: func() (*GlobalConfiguration, error) { return LoadGlobal("") }},
		{name: "LoadGlobalFromEnv", load: LoadGlobalFromEnv},
	}
	for _, loader := range loaders {
		t.Run(loader.name, func(t *testing.T) {
			hook.Reset()

			config, err := loader.load()
			require.NoError(t, err)
			require.Equal(t, url+"&default_query_exec_mode=cache_describe", config.DB.URL)

			var notices []string
			for _, entry := range hook.AllEntries() {
				if strings.Contains(entry.Message, "database URL") {
					require.Equal(t, logrus.WarnLevel, entry.Level)
					notices = append(notices, entry.Message)
				}
			}
			require.Len(t, notices, 1)
			require.Contains(t, notices[0], "prefer_simple_protocol")
			require.Contains(t, notices[0], "min_read_buffer_size")
			require.NotContains(t, notices[0], "s3cr3t")
			require.NotContains(t, notices[0], "db.internal")
		})
	}

	// A value the option never accepted stops the load, and the error does
	// not repeat the URL.
	t.Run("invalid value", func(t *testing.T) {
		t.Setenv("GOTRUE_DB_DATABASE_URL", url+"&statement_cache_mode=none")

		config, err := LoadGlobal("")
		require.Error(t, err)
		require.Nil(t, config)
		require.Contains(t, err.Error(), "statement_cache_mode")
		require.NotContains(t, err.Error(), "s3cr3t")
		require.NotContains(t, err.Error(), "db.internal")
	})
}
