package api

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	adminclient "github.com/supabase/auth/client/admin"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
)

func (ts *SSOTestSuite) TestRepairedSCIMAccountRemainsReadableByAdminClients() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	orphan, err := models.NewUser("", f.user.GetEmail(), "", f.user.Aud, nil)
	require.NoError(t, err)
	orphan.Role, orphan.IsSSOUser = f.user.Role, true
	require.NoError(t, ts.API.db.Create(orphan))
	require.NoError(t, orphan.Confirm(ts.API.db))
	subject := uuid.Must(uuid.NewV4()).String()
	identity, err := models.NewIdentity(orphan, "sso:"+f.provider.ID.String(), map[string]interface{}{"sub": subject, "email": orphan.GetEmail()})
	require.NoError(t, err)
	require.NoError(t, ts.API.db.Create(identity))
	old, err := models.GrantAuthenticatedUser(ts.API.db, orphan, models.GrantParams{})
	require.NoError(t, err)
	repair := func() {
		t.Helper()
		require.NoError(t, ts.API.db.RawQuery("SELECT appflowy_scim_repair_saml_identity(?, ?, ?)", f.provider.ID, f.user.ID, orphan.ID).Exec())
	}
	repair()

	get := func(path string, result interface{}) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		require.Equal(t, http.StatusOK, w.Code)
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), result))
	}
	var list struct {
		Users []adminclient.UserSchema `json:"users"`
	}
	get("/admin/users", &list)
	require.Len(t, list.Users, 2)
	var retired adminclient.UserSchema
	get("/admin/users/"+orphan.ID.String(), &retired)
	require.NotNil(t, retired.Id)
	require.Equal(t, orphan.ID.String(), retired.Id.String())
	require.NotNil(t, retired.BannedUntil)
	require.Equal(t, 9999, retired.BannedUntil.Year())
	var canonical adminclient.UserSchema
	get("/admin/users/"+f.user.ID.String(), &canonical)
	require.Nil(t, canonical.BannedUntil)

	loaded, err := models.FindUserByID(ts.API.db, orphan.ID)
	require.NoError(t, err)
	require.True(t, loaded.IsBanned())
	// Persisting an unrelated update or re-saving the ban must keep the exact
	// permanent retirement condition checked by the native repair receipt.
	require.NoError(t, loaded.UpdateBannedUntil(ts.API.db))
	repair()
	require.Equal(t, f.user.ID, ts.linkSCIMSAMLSubject(f, subject).ID)
	response := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": old.Token})
	require.Contains(t, response.Body.String(), string(apierrors.ErrorCodeRefreshTokenNotFound))
}

func (ts *SSOTestSuite) TestLegacySAMLNameIDChangesPreserveOnlyUnambiguousAccess() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	user := ts.linkSCIMSAMLUser(f)
	newLegacySession := func() string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
		issued, err := ts.API.issueRefreshToken(req, http.Header{}, ts.API.db, user, models.SSOSAML, models.GrantParams{SAMLProviderID: &f.provider.ID})
		require.NoError(t, err)
		require.NoError(t, ts.API.db.RawQuery("DELETE FROM sso_scim_sessions WHERE session_id=?", ts.samlCompatibilitySessionID(issued.Token)).Exec())
		return issued.RefreshToken
	}
	allowed, ambiguous, revoked, missing := newLegacySession(), newLegacySession(), newLegacySession(), newLegacySession()
	assertGrants := func(refresh string, expected int, code apierrors.ErrorCode) {
		t.Helper()
		verifier := "isolated-legacy-saml-authorization-code-verifier"
		digest := sha256.Sum256([]byte(verifier))
		// Legacy flow state without a provider UUID takes the same fallback as
		// a session that predates persistent provider provenance.
		flow, err := models.NewFlowState(models.FlowStateParams{
			ProviderType: "sso", AuthenticationMethod: models.SSOSAML,
			CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "s256",
		})
		require.NoError(t, err)
		authCode, now := uuid.Must(uuid.NewV4()).String(), time.Now()
		flow.AuthCode, flow.AuthCodeIssuedAt, flow.UserID = &authCode, &now, &user.ID
		require.NoError(t, ts.API.db.Create(flow))
		for _, response := range []*httptest.ResponseRecorder{
			ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refresh}),
			ts.scimTokenRequest("pkce", map[string]string{"auth_code": authCode, "code_verifier": verifier}),
		} {
			require.Equal(t, expected, response.Code)
			if expected == http.StatusOK {
				var result AccessTokenResponse
				require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
				require.Equal(t, f.user.ID, result.User.ID)
			} else {
				require.Contains(t, response.Body.String(), string(code))
			}
		}
	}
	addIdentity := func(providerID uuid.UUID, sub string) {
		t.Helper()
		identity, err := models.NewIdentity(user, "sso:"+providerID.String(), map[string]interface{}{"sub": sub, "email": user.GetEmail()})
		require.NoError(t, err)
		require.NoError(t, ts.API.db.Create(identity))
	}
	addIdentity(f.provider.ID, "previous-subject")
	assertGrants(allowed, http.StatusOK, "")
	other := uuid.Must(uuid.NewV4())
	addIdentity(other, "different-provider-subject")
	assertGrants(ambiguous, http.StatusForbidden, apierrors.ErrorCodeSAMLSCIMIdentityConflict)
	require.NoError(t, ts.API.db.RawQuery("DELETE FROM identities WHERE user_id=? AND provider=?", user.ID, "sso:"+other.String()).Exec())
	ts.setSCIMSAMLEligibility(f, false)
	assertGrants(revoked, http.StatusForbidden, apierrors.ErrorCodeSAMLSCIMProvisioningRequired)
	require.NoError(t, ts.API.db.RawQuery("DELETE FROM identities WHERE user_id=? AND provider=?", user.ID, "sso:"+f.provider.ID.String()).Exec())
	assertGrants(missing, http.StatusForbidden, apierrors.ErrorCodeSAMLSCIMIdentityConflict)
}
