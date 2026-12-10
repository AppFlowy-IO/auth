package models

import (
	"time"

	"github.com/jackc/pgx/v5/pgtype"
)

// BanExpiry keeps PostgreSQL's permanent ban distinct from a timed ban. Admin
// clients still receive the RFC 3339 date-time accepted by earlier releases.
type BanExpiry struct {
	pgtype.Timestamptz
}

// NewBanExpiry builds a timed ban. A nil expiry continues to mean no ban.
func NewBanExpiry(t time.Time) *BanExpiry {
	return &BanExpiry{pgtype.Timestamptz{Time: t, Valid: true}}
}

func (b BanExpiry) isZero() bool {
	return !b.Valid || (b.InfinityModifier == pgtype.Finite && b.Time.IsZero())
}

func (b *BanExpiry) activeAt(now time.Time) bool {
	return b != nil && b.Valid && (b.InfinityModifier == pgtype.Infinity ||
		(b.InfinityModifier == pgtype.Finite && now.Before(b.Time)))
}

// MarshalJSON projects infinity into the date range supported by API clients.
// Database writes use pgtype's original value, including its infinity modifier.
func (b BanExpiry) MarshalJSON() ([]byte, error) {
	if b.Valid {
		switch b.InfinityModifier {
		case pgtype.Infinity:
			return []byte(`"9999-12-31T23:59:59Z"`), nil
		case pgtype.NegativeInfinity:
			return []byte(`"0001-01-01T00:00:00Z"`), nil
		default:
			return b.Time.MarshalJSON()
		}
	}
	return []byte("null"), nil
}
