package tokens

import (
	"errors"

	"github.com/gofrs/uuid"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

// SAMLProvisioningError translates expected admission failures into stable
// callback codes without exposing another account or provisioning connection.
func SAMLProvisioningError(err error) error {
	switch {
	case errors.Is(err, models.ErrSAMLProvisioningRequired):
		return apierrors.NewForbiddenError(apierrors.ErrorCodeSAMLSCIMProvisioningRequired,
			"Your account has not been provisioned for this sign-in method. Contact your administrator.")
	case errors.Is(err, models.ErrSAMLIdentityConflict):
		return apierrors.NewForbiddenError(apierrors.ErrorCodeSAMLSCIMIdentityConflict,
			"Your sign-in identity does not match the provisioned account. Contact your administrator.")
	case errors.Is(err, models.ErrSAMLProvisionedUserBanned):
		return apierrors.NewForbiddenError(apierrors.ErrorCodeUserBanned, "User is banned")
	default:
		return err
	}
}

// LockSAMLSession fences a SAML session's authentication source and provisioning
// state. Callers must invoke it before taking session locks in their transaction.
func (s *Service) LockSAMLSession(tx *storage.Connection, user *models.User, session *models.Session) (*uuid.UUID, error) {
	if !models.HasSAMLAuthentication(session) {
		return nil, nil
	}
	providerID, err := models.SAMLSessionProvider(tx, session.ID, user.ID)
	if err != nil {
		return nil, SAMLProvisioningError(err)
	}
	if err = models.LockSCIMSAMLUser(tx, s.config, *providerID, user.ID, user.Aud); err != nil {
		return nil, SAMLProvisioningError(err)
	}
	return providerID, nil
}
