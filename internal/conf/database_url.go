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
	queryExecModeOption              = "default_query_exec_mode"
)

// translateLegacyDatabaseURLOptions rewrites the pgx v4 options of a PostgreSQL
// connection URL to their pgx v5 equivalent:
//
//	statement_cache_mode=describe  -> default_query_exec_mode=cache_describe
//	statement_cache_mode=prepare   -> removed (the v5 default)
//	prefer_simple_protocol=true    -> default_query_exec_mode=cache_describe
//	prefer_simple_protocol=false   -> removed (the v5 default)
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
			// Like pgx, only the first occurrence of an option counts.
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
		case queryExecModeOption:
			explicit = true
		}
		kept = append(kept, pair)
	}
	if len(found) == 0 {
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

	replacement := "removed, the driver default applies"
	switch {
	case explicit:
		replacement = "removed, " + queryExecModeOption + " is set and takes precedence"
	case mode != "":
		kept = append(kept, queryExecModeOption+"="+mode)
		replacement = "replaced with " + queryExecModeOption + "=" + mode
	}

	translated = base
	if len(kept) > 0 {
		translated += "?" + strings.Join(kept, "&")
	}
	if hasFragment {
		translated += "#" + fragment
	}

	subject, verb := "option "+found[0]+" is", "was"
	if len(found) > 1 {
		subject, verb = "options "+strings.Join(found, " and ")+" are", "were"
	}
	warning = fmt.Sprintf(
		"DEPRECATION NOTICE: database URL %s no longer supported by the PostgreSQL driver and %s %s; update the database URL",
		subject, verb, replacement)
	return translated, warning, nil
}
