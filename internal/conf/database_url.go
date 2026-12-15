package conf

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// Connection URL options of pgx v4 that pgx v5 no longer consumes. v5 forwards
// any option it does not know to PostgreSQL as a startup parameter, and the
// server then refuses the connection. They were the usual way to run behind a
// transaction pooler such as PgBouncer, so they are translated to the v5
// option instead of being left to fail at startup.
const (
	legacyStatementCacheModeOption   = "statement_cache_mode"
	legacyPreferSimpleProtocolOption = "prefer_simple_protocol"
	legacyMinReadBufferSizeOption    = "min_read_buffer_size"
	queryExecModeOption              = "default_query_exec_mode"

	// Read by both versions, but with a different effect when it is 0.
	statementCacheCapacityOption = "statement_cache_capacity"
)

// translateLegacyDatabaseURLOptions rewrites the pgx v4 options of a PostgreSQL
// connection URL to their pgx v5 equivalent:
//
//	statement_cache_mode=describe  -> default_query_exec_mode=cache_describe
//	statement_cache_mode=prepare   -> removed (the v5 default)
//	prefer_simple_protocol=true    -> default_query_exec_mode=cache_describe
//	prefer_simple_protocol=false   -> removed (the v5 default)
//	min_read_buffer_size=<n>       -> removed (v5 has no such setting)
//
// statement_cache_capacity=0 (or less) made v4 describe every query on an
// unnamed statement. v5 still accepts it, but its default mode then has no
// statement cache and fails every query. Unless the options above already set a
// mode, default_query_exec_mode=describe_exec, which is what v4 did, is added
// and statement_cache_capacity is kept.
//
// An explicit default_query_exec_mode always wins, and the legacy options are
// then only removed. All other parts of the URL are kept byte for byte, and a
// URL without legacy options is returned unchanged. The returned warning is
// empty when nothing was translated; it names options only, never the URL.
func translateLegacyDatabaseURLOptions(rawURL string) (translated, warning string, err error) {
	// Same test pgx uses to tell a URL from a keyword/value connection string.
	if !strings.HasPrefix(rawURL, "postgres://") && !strings.HasPrefix(rawURL, "postgresql://") {
		return rawURL, "", nil
	}

	rest, fragment, hasFragment := strings.Cut(rawURL, "#")
	base, query, hasQuery := strings.Cut(rest, "?")
	if !hasQuery {
		return rawURL, "", nil
	}

	var (
		kept     []string
		found    []string
		legacy   = make(map[string]string)
		explicit bool
		capacity *string
		minRead  bool
	)
	for _, pair := range strings.Split(query, "&") {
		rawKey, rawValue, _ := strings.Cut(pair, "=")
		key, kerr := url.QueryUnescape(rawKey)
		if kerr != nil {
			kept = append(kept, pair)
			continue
		}

		switch key {
		case legacyStatementCacheModeOption, legacyPreferSimpleProtocolOption:
			// Like pgx v4, which read them, only the first occurrence counts.
			if _, seen := legacy[key]; !seen {
				value, verr := url.QueryUnescape(rawValue)
				if verr != nil {
					// Keeps its "%", so it is refused below like any other
					// value the option does not accept.
					value = rawValue
				}
				legacy[key] = value
				found = append(found, key)
			}
			continue
		case legacyMinReadBufferSizeOption:
			// v5 has no such setting, so the value does not matter.
			minRead = true
			continue
		case queryExecModeOption:
			explicit = true
		case statementCacheCapacityOption:
			// pgx v5 reads it, and takes the last occurrence.
			value, _ := url.PathUnescape(rawValue)
			capacity = &value
		}
		kept = append(kept, pair)
	}

	// A value pgx cannot parse is left for pgx to refuse, as v4 did.
	cacheDisabled := false
	if capacity != nil && !explicit {
		n, perr := strconv.ParseInt(*capacity, 10, 32)
		cacheDisabled = perr == nil && n <= 0
	}
	if len(found) == 0 && !minRead && !cacheDisabled {
		return rawURL, "", nil
	}

	mode := ""
	if value, ok := legacy[legacyStatementCacheModeOption]; ok {
		switch value {
		case "describe":
			mode = "cache_describe"
		case "prepare":
		default:
			return "", "", fmt.Errorf(
				"database URL option %s must be \"prepare\" or \"describe\"; it is deprecated, use %s instead",
				legacyStatementCacheModeOption, queryExecModeOption)
		}
	}
	if value, ok := legacy[legacyPreferSimpleProtocolOption]; ok {
		simple, perr := strconv.ParseBool(value)
		if perr != nil {
			return "", "", fmt.Errorf(
				"database URL option %s must be \"true\" or \"false\"; it is deprecated, use %s instead",
				legacyPreferSimpleProtocolOption, queryExecModeOption)
		}
		if simple {
			// Not simple_protocol: in pgx v5 that mode sends a []byte argument as
			// bytea, and the JSON columns of WebAuthn challenges, WebAuthn
			// credentials and custom OAuth providers are written from []byte, so
			// those inserts fail. The option was set to keep named prepared
			// statements off a transaction pooler; cache_describe does that and
			// keeps every query working.
			mode = "cache_describe"
		}
	}

	var notes []string
	if len(found) > 0 {
		replacement := "removed, the driver default applies"
		switch {
		case explicit:
			replacement = "removed, " + queryExecModeOption + " is set and takes precedence"
		case mode != "":
			replacement = "replaced with " + queryExecModeOption + "=" + mode
		case cacheDisabled:
			replacement = "removed"
		}

		subject, verb := "option "+found[0]+" is", "was"
		if len(found) > 1 {
			subject, verb = "options "+strings.Join(found, " and ")+" are", "were"
		}
		notes = append(notes, fmt.Sprintf(
			"database URL %s no longer supported by the PostgreSQL driver and %s %s",
			subject, verb, replacement))
	}
	if minRead {
		notes = append(notes, "database URL option "+legacyMinReadBufferSizeOption+
			" is no longer supported by the PostgreSQL driver and was removed")
	}
	if mode == "" && cacheDisabled {
		// Not exec or simple_protocol: both send a []byte argument as bytea
		// (see above). describe_exec asks the server for the parameter types.
		mode = "describe_exec"
		notes = append(notes, "database URL option "+statementCacheCapacityOption+"="+*capacity+
			" leaves the PostgreSQL driver without the statement cache its default mode needs, so "+
			queryExecModeOption+"="+mode+" was added")
	}
	if mode != "" && !explicit {
		kept = append(kept, queryExecModeOption+"="+mode)
	}

	translated = base
	if len(kept) > 0 {
		translated += "?" + strings.Join(kept, "&")
	}
	if hasFragment {
		translated += "#" + fragment
	}

	warning = "DEPRECATION NOTICE: " + strings.Join(notes, "; ") + "; update the database URL"
	return translated, warning, nil
}
