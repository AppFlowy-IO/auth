package models

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestBanExpiryPreservesDatabaseValuesAndClientDates(t *testing.T) {
	now := time.Date(2025, 3, 1, 12, 0, 0, 0, time.UTC)
	finite := now.Add(time.Hour + 456*time.Microsecond)
	for _, tc := range []struct {
		name   string
		value  interface{}
		wire   string
		active bool
	}{
		{"null", nil, "null", false},
		{"finite", finite, `"2025-03-01T13:00:00.000456Z"`, true},
		{"expired", now, `"2025-03-01T12:00:00Z"`, false},
		{"permanent", "infinity", `"9999-12-31T23:59:59Z"`, true},
		{"negative infinity", "-infinity", `"0001-01-01T00:00:00Z"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var expiry BanExpiry
			require.NoError(t, expiry.Scan(tc.value))
			got, err := expiry.Value()
			require.NoError(t, err)
			require.Equal(t, tc.value, got)
			require.Equal(t, tc.active, expiry.activeAt(now))
			wire, err := json.Marshal(expiry)
			require.NoError(t, err)
			require.Equal(t, tc.wire, string(wire))
			var clientDate *time.Time
			require.NoError(t, json.Unmarshal(wire, &clientDate))
		})
	}
	require.False(t, (*BanExpiry)(nil).activeAt(now))
}
