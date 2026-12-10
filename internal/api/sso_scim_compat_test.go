package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/gofrs/uuid"
	"github.com/pquerna/otp/totp"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
	"github.com/supabase/auth/internal/utilities"
)

type samlSCIMEnrollment int

const (
	noSCIMEnrollment samlSCIMEnrollment = iota
	scimEnrollmentBeforeSession
	scimEnrollmentAfterSession
)

func (ts *SSOTestSuite) TestLegacySAMLProviderDeletionPreservesSession() {
	ts.samlProviderDeletionSession(noSCIMEnrollment, false)
}

func (ts *SSOTestSuite) TestPreUpgradeLegacySAMLProviderDeletionPreservesSession() {
	ts.samlProviderDeletionSession(noSCIMEnrollment, true)
}

func (ts *SSOTestSuite) TestSCIMSAMLProviderDeletionRevokesSession() {
	ts.samlProviderDeletionSession(scimEnrollmentBeforeSession, false)
}

func (ts *SSOTestSuite) TestPreUpgradeSCIMSAMLProviderDeletionRevokesSession() {
	ts.samlProviderDeletionSession(scimEnrollmentBeforeSession, true)
}

func (ts *SSOTestSuite) TestSCIMSAMLProviderDeletionRevokesPreExistingSession() {
	ts.samlProviderDeletionSession(scimEnrollmentAfterSession, false)
}

func (ts *SSOTestSuite) TestSCIMSAMLProviderDeletionRevokesPreExistingPreUpgradeSession() {
	ts.samlProviderDeletionSession(scimEnrollmentAfterSession, true)
}

// Deleting a legacy provider historically leaves its sessions usable. A provider
// that opted into SCIM must keep refusing tokens after its configuration is gone.
// Exercise both refresh and MFA: they enter the session policy through different
// token-issuance paths.
func (ts *SSOTestSuite) samlProviderDeletionSession(enrollment samlSCIMEnrollment, preUpgrade bool) {
	t := ts.T()
	managed := enrollment != noSCIMEnrollment
	var sso *models.SSOProvider
	var user *models.User
	if enrollment == scimEnrollmentBeforeSession {
		f := ts.provisionSCIMSAMLUser()
		sso = f.provider
		user = ts.linkSCIMSAMLUser(f)
	} else {
		sso, user = ts.createLegacySAMLUser()
	}
	var scimRequired bool
	require.NoError(t, ts.API.db.RawQuery("SELECT scim_required FROM sso_providers WHERE id=?", sso.ID).First(&scimRequired))
	require.Equal(t, enrollment == scimEnrollmentBeforeSession, scimRequired, "fixture must exercise the intended initial provider policy")

	request := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
	issued, err := ts.API.issueRefreshToken(request, http.Header{}, ts.API.db, user, models.SSOSAML, models.GrantParams{SAMLProviderID: &sso.ID})
	require.NoError(t, err)
	sessionID := ts.samlCompatibilitySessionID(issued.Token)
	var provenanceCount int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM sso_scim_sessions WHERE session_id=? AND sso_provider_id=?", sessionID, sso.ID).First(&provenanceCount))
	require.Equal(t, 1, provenanceCount, "new sessions must start with durable provider provenance")

	before := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusOK, before.Code, "refresh must work before deleting the provider")
	var refreshed AccessTokenResponse
	require.NoError(t, json.Unmarshal(before.Body.Bytes(), &refreshed))
	require.Equal(t, user.ID, refreshed.User.ID)
	require.Equal(t, sessionID, ts.samlCompatibilitySessionID(refreshed.Token))
	if preUpgrade {
		// Released servers did not record which provider issued a session.
		require.NoError(t, ts.API.db.RawQuery("DELETE FROM sso_scim_sessions WHERE session_id=?", sessionID).Exec())
	}
	if enrollment == scimEnrollmentAfterSession {
		// Enabling SCIM must protect sessions that already existed, including
		// sessions issued by a released server without a provenance row.
		connectionID := uuid.Must(uuid.NewV4())
		resourceID := uuid.Must(uuid.NewV4())
		require.NoError(t, ts.API.db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", connectionID, sso.ID).Exec())
		require.NoError(t, ts.API.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, true)", connectionID, resourceID, user.ID, user.GetEmail()).Exec())
		enrolled := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refreshed.RefreshToken})
		require.Equal(t, http.StatusOK, enrolled.Code, "the provisioned legacy account must still refresh before provider deletion")
		require.NoError(t, json.Unmarshal(enrolled.Body.Bytes(), &refreshed))
		require.Equal(t, user.ID, refreshed.User.ID)
		require.Equal(t, sessionID, ts.samlCompatibilitySessionID(refreshed.Token))
	}

	factor := models.NewTOTPFactor(user, "SAML compatibility factor")
	key, err := totp.Generate(totp.GenerateOpts{Issuer: "example.test", AccountName: user.GetEmail()})
	require.NoError(t, err)
	require.NoError(t, factor.SetSecret(key.Secret(), ts.Config.Security.DBEncryption.Encrypt, ts.Config.Security.DBEncryption.EncryptionKeyID, ts.Config.Security.DBEncryption.EncryptionKey))
	require.NoError(t, ts.API.db.Create(factor))
	var verifyBody bytes.Buffer
	verifyRequest := httptest.NewRequest(http.MethodPost, "/factors/"+factor.ID.String()+"/verify", &verifyBody)
	verifyRequest.Header.Set("Authorization", "Bearer "+refreshed.Token)
	verifyRequest.Header.Set("Content-Type", "application/json")
	challenge := factor.CreateChallenge(utilities.GetIPAddress(verifyRequest))
	require.NoError(t, ts.API.db.Create(challenge))
	code, err := totp.GenerateCode(key.Secret(), time.Now().UTC())
	require.NoError(t, err)
	require.NoError(t, json.NewEncoder(&verifyBody).Encode(map[string]interface{}{"challenge_id": challenge.ID, "code": code}))

	deleteRequest := httptest.NewRequest(http.MethodDelete, "/admin/sso/providers/"+sso.ID.String(), nil)
	deleteRequest.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
	deleted := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(deleted, deleteRequest)
	require.Equal(t, http.StatusOK, deleted.Code, "supported admin deletion must succeed")
	var providerCount int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM sso_providers WHERE id=?", sso.ID).First(&providerCount))
	require.Zero(t, providerCount, "the test must exercise a missing provider, not just a disabled one")

	after := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refreshed.RefreshToken})
	verified := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(verified, verifyRequest)
	for operation, response := range map[string]*httptest.ResponseRecorder{"refresh": after, "MFA verification": verified} {
		if managed {
			require.Equalf(t, http.StatusForbidden, response.Code, "%s must refuse tokens after deleting a SCIM-managed provider", operation)
			var failure apierrors.HTTPError
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &failure))
			require.Equal(t, apierrors.ErrorCodeSAMLSCIMProvisioningRequired, failure.ErrorCode)
			require.NotContains(t, response.Body.String(), "access_token")
			require.NotContains(t, response.Body.String(), "refresh_token")
		} else {
			require.Equalf(t, http.StatusOK, response.Code, "%s must preserve legacy behavior for a never-managed provider", operation)
			var token AccessTokenResponse
			require.NoError(t, json.Unmarshal(response.Body.Bytes(), &token))
			require.Equal(t, user.ID, token.User.ID, "existing sessions must retain their canonical account")
			require.Equal(t, sessionID, ts.samlCompatibilitySessionID(token.Token))
			require.NotEmpty(t, token.RefreshToken)
		}
	}
	if !managed {
		var token AccessTokenResponse
		require.NoError(t, json.Unmarshal(verified.Body.Bytes(), &token))
		ctx, err := ts.API.parseJWTClaims(token.Token, request)
		require.NoError(t, err)
		require.Equal(t, models.AAL2.String(), getClaims(ctx).AuthenticatorAssuranceLevel, "MFA must actually upgrade the original SAML session")
	}
}

func (ts *SSOTestSuite) samlCompatibilitySessionID(token string) uuid.UUID {
	ctx, err := ts.API.parseJWTClaims(token, httptest.NewRequest(http.MethodGet, "/user", nil))
	require.NoError(ts.T(), err)
	sessionID, err := uuid.FromString(getClaims(ctx).SessionId)
	require.NoError(ts.T(), err)
	return sessionID
}

func (ts *SSOTestSuite) createLegacySAMLUser() (*models.SSOProvider, *models.User) {
	t := ts.T()
	sso := &models.SSOProvider{ID: uuid.Must(uuid.NewV4()), SAMLProvider: models.SAMLProvider{
		EntityID: "https://legacy-idp.example.test/" + uuid.Must(uuid.NewV4()).String(), MetadataXML: "<metadata />",
	}}
	require.NoError(t, ts.API.db.Eager().Create(sso))
	var user *models.User
	err := ts.API.db.Transaction(func(tx *storage.Connection) error {
		data := &provider.UserProvidedData{
			Emails:   []provider.Email{{Email: "legacy-saml@example.test", Verified: true, Primary: true}},
			Metadata: &provider.Claims{Subject: "legacy-subject", Email: "legacy-saml@example.test", EmailVerified: true},
		}
		decision, created, err := ts.API.createAccountFromExternalIdentity(tx, httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil), data, "sso:"+sso.ID.String(), false)
		if err != nil {
			return err
		}
		require.Equal(t, models.CreateAccount, decision, "legacy SAML must still support just-in-time account creation")
		user = created
		return nil
	})
	require.NoError(t, err)
	return sso, user
}
