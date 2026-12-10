package api

import "github.com/supabase/auth/internal/tokens"

// samlProvisioningError keeps expected linking failures out of the generic 500
// callback path. Messages deliberately identify no other account or workspace.
func samlProvisioningError(err error) error {
	return tokens.SAMLProvisioningError(err)
}
