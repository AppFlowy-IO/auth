package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

type apiSCIMSAMLFixture struct {
	provider     *models.SSOProvider
	user         *models.User
	connectionID uuid.UUID
	resourceID   uuid.UUID
}

func (ts *SSOTestSuite) provisionSCIMSAMLUser() apiSCIMSAMLFixture {
	t := ts.T()
	f := apiSCIMSAMLFixture{connectionID: uuid.Must(uuid.NewV4()), resourceID: uuid.Must(uuid.NewV4())}
	f.provider = &models.SSOProvider{ID: uuid.Must(uuid.NewV4()), SAMLProvider: models.SAMLProvider{
		EntityID: "https://idp.example.test/" + uuid.Must(uuid.NewV4()).String(), MetadataXML: "<metadata />",
	}}
	require.NoError(t, ts.API.db.Eager().Create(f.provider))
	var err error
	f.user, err = models.NewUser("", "alice@example.test", "", ts.Config.JWT.Aud, nil)
	require.NoError(t, err)
	f.user.Role = ts.Config.JWT.DefaultGroupName
	require.NoError(t, ts.API.db.Create(f.user))
	require.NoError(t, f.user.Confirm(ts.API.db))
	identity, err := models.NewIdentity(f.user, "email", map[string]interface{}{"sub": f.user.ID.String(), "email": f.user.GetEmail()})
	require.NoError(t, err)
	require.NoError(t, ts.API.db.Create(identity))
	require.NoError(t, ts.API.db.RawQuery("SELECT appflowy_scim_set_connection(?, ?, true)", f.connectionID, f.provider.ID).Exec())
	ts.setSCIMSAMLEligibility(f, true)
	return f
}

func (ts *SSOTestSuite) setSCIMSAMLEligibility(f apiSCIMSAMLFixture, eligible bool) {
	require.NoError(ts.T(), ts.API.db.RawQuery("SELECT appflowy_scim_set_user_binding(?, ?, ?, ?, ?)", f.connectionID, f.resourceID, f.user.ID, f.user.GetEmail(), eligible).Exec())
}

func (ts *SSOTestSuite) linkSCIMSAMLUser(f apiSCIMSAMLFixture) *models.User {
	return ts.linkSCIMSAMLSubject(f, "okta-person-1")
}

func (ts *SSOTestSuite) linkSCIMSAMLSubject(f apiSCIMSAMLFixture, subject string) *models.User {
	var linked *models.User
	err := ts.API.db.Transaction(func(tx *storage.Connection) error {
		data := &provider.UserProvidedData{
			Emails:   []provider.Email{{Email: f.user.GetEmail(), Verified: true, Primary: true}},
			Metadata: &provider.Claims{Subject: subject, Email: f.user.GetEmail(), EmailVerified: true},
		}
		decision, user, err := ts.API.createAccountFromExternalIdentity(tx, httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil), data, "sso:"+f.provider.ID.String(), false)
		if err != nil {
			return err
		}
		require.Contains(ts.T(), []models.AccountLinkingDecision{models.LinkAccount, models.AccountExists}, decision)
		linked = user
		return nil
	})
	require.NoError(ts.T(), err)
	return linked
}

func (ts *SSOTestSuite) scimTokenRequest(grant string, body map[string]string) *httptest.ResponseRecorder {
	var buf bytes.Buffer
	require.NoError(ts.T(), json.NewEncoder(&buf).Encode(body))
	req := httptest.NewRequest(http.MethodPost, "/token?grant_type="+grant, &buf)
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	return w
}

func (ts *SSOTestSuite) TestSCIMSAMLCanonicalTokenAndRefreshRevocation() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	// Linking a provisioned identity must not require enabling public signup.
	ts.Config.DisableSignup = true
	t.Cleanup(func() { ts.Config.DisableSignup = false })
	linked := ts.linkSCIMSAMLUser(f)
	require.Equal(t, f.user.ID, linked.ID)
	request := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
	issued, err := ts.API.issueRefreshToken(request, http.Header{}, ts.API.db, linked, models.SSOSAML, models.GrantParams{SAMLProviderID: &f.provider.ID})
	require.NoError(t, err)
	require.Equal(t, f.user.ID, issued.User.ID)
	var claims struct {
		Subject string            `json:"sub"`
		AMR     []models.AMREntry `json:"amr"`
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.Split(issued.Token, ".")[1])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(payload, &claims))
	require.Equal(t, f.user.ID.String(), claims.Subject)
	require.Contains(t, claims.AMR, models.AMREntry{Method: models.SSOSAML.String(), Timestamp: claims.AMR[0].Timestamp, Provider: f.provider.ID.String()})
	var sessionID uuid.UUID
	require.NoError(t, ts.API.db.RawQuery("SELECT session_id FROM sso_scim_sessions WHERE sso_provider_id=?", f.provider.ID).First(&sessionID))
	allowed := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
	var refreshed AccessTokenResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &refreshed))
	require.Equal(t, f.user.ID, refreshed.User.ID)
	require.NotEmpty(t, refreshed.Token)
	// Old sessions have no provenance row. A single SAML identity can still be
	// resolved after linking added an email identity to the same user.
	require.NoError(t, ts.API.db.RawQuery("DELETE FROM sso_scim_sessions WHERE session_id=?", sessionID).Exec())
	legacy := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refreshed.RefreshToken})
	require.Equal(t, http.StatusOK, legacy.Code, legacy.Body.String())
	require.NoError(t, json.Unmarshal(legacy.Body.Bytes(), &refreshed))
	ts.setSCIMSAMLEligibility(f, false)
	_, _, err = ts.API.generateAccessToken(request, ts.API.db, linked, &sessionID, models.TOTPSignIn)
	require.Error(t, err, "MFA and other direct token issuance must recheck provisioning too")
	require.Equal(t, apierrors.ErrorCodeSAMLSCIMProvisioningRequired, err.(*apierrors.HTTPError).ErrorCode)
	denied := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refreshed.RefreshToken})
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	var failure apierrors.HTTPError
	require.NoError(t, json.Unmarshal(denied.Body.Bytes(), &failure))
	require.Equal(t, apierrors.ErrorCodeSAMLSCIMProvisioningRequired, failure.ErrorCode)
	require.NotContains(t, denied.Body.String(), "access_token")
	ts.setSCIMSAMLEligibility(f, true)
	restored := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": refreshed.RefreshToken})
	require.Equal(t, http.StatusOK, restored.Code, restored.Body.String())
	var count int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM users").First(&count))
	require.Equal(t, 1, count)
}

func (ts *SSOTestSuite) TestSCIMSAMLPKCERechecksProvisioningBeforeTokens() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	linked := ts.linkSCIMSAMLUser(f)
	verifier := "scim-saml-verifier-with-enough-entropy-for-this-isolated-test"
	digest := sha256.Sum256([]byte(verifier))
	flow, err := models.NewFlowState(models.FlowStateParams{
		ProviderType: "sso:" + f.provider.ID.String(), AuthenticationMethod: models.SSOSAML,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "s256",
	})
	require.NoError(t, err)
	code := "scim-saml-pkce-test-code"
	flow.AuthCode = &code
	flow.UserID = &linked.ID
	now := time.Now()
	flow.AuthCodeIssuedAt = &now
	require.NoError(t, ts.API.db.Create(flow))
	ts.setSCIMSAMLEligibility(f, false)
	denied := ts.scimTokenRequest("pkce", map[string]string{"auth_code": code, "code_verifier": verifier})
	require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
	require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSCIMProvisioningRequired)
	var sessions int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM sessions").First(&sessions))
	require.Zero(t, sessions)
	ts.setSCIMSAMLEligibility(f, true)
	allowed := ts.scimTokenRequest("pkce", map[string]string{"auth_code": code, "code_verifier": verifier})
	require.Equal(t, http.StatusOK, allowed.Code, allowed.Body.String())
	var response AccessTokenResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &response))
	require.Equal(t, f.user.ID, response.User.ID)
	require.NotEmpty(t, response.Token)
}

func (ts *SSOTestSuite) TestSCIMSAMLAdminCannotAccidentallyRestoreJIT() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	request := func(body map[string]interface{}) *httptest.ResponseRecorder {
		var buf bytes.Buffer
		require.NoError(t, json.NewEncoder(&buf).Encode(body))
		req := httptest.NewRequest(http.MethodPut, "/admin/sso/providers/"+f.provider.ID.String(), &buf)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}
	denied := request(map[string]interface{}{"scim_required": false})
	require.Equal(t, http.StatusBadRequest, denied.Code, denied.Body.String())
	updated := request(map[string]interface{}{"resource_id": "renamed-provider-resource"})
	require.Equal(t, http.StatusOK, updated.Code, updated.Body.String())
	var provider models.SSOProvider
	require.NoError(t, json.Unmarshal(updated.Body.Bytes(), &provider))
	require.True(t, provider.SCIMRequired)
	require.Equal(t, f.provider.ID, provider.ID)
}

const signedSAMLVerifier = "signed-saml-acs-pkce-verifier-for-this-isolated-auth-test"

func (ts *SSOTestSuite) signedSAMLPKCE(f apiSCIMSAMLFixture, callback string, notAfter *time.Time) func(bool) *httptest.ResponseRecorder {
	t := ts.T()
	metadataURL, err := url.Parse(f.provider.SAMLProvider.EntityID)
	require.NoError(t, err)
	ssoURL, err := url.Parse("https://idp.example.test/sso")
	require.NoError(t, err)
	// The isolated IdP signs real assertions and responses. Reuse the public
	// test fixture key; no external identity-provider service is contacted.
	idp := &saml.IdentityProvider{Key: ts.Config.SAML.RSAPrivateKey, Certificate: ts.Config.SAML.Certificate, MetadataURL: *metadataURL, SSOURL: *ssoURL}
	metadata, err := xml.Marshal(idp.Metadata())
	require.NoError(t, err)
	f.provider.SAMLProvider.MetadataXML = string(metadata)
	require.NoError(t, ts.API.db.UpdateOnly(&f.provider.SAMLProvider, "metadata_xml"))
	sp := ts.API.getSAMLServiceProvider(idp.Metadata(), false)
	digest := sha256.Sum256([]byte(signedSAMLVerifier))
	return func(tamper bool) *httptest.ResponseRecorder {
		var input bytes.Buffer
		require.NoError(t, json.NewEncoder(&input).Encode(map[string]interface{}{
			"provider_id": f.provider.ID.String(), "redirect_to": callback, "skip_http_redirect": true,
			"code_challenge": base64.RawURLEncoding.EncodeToString(digest[:]), "code_challenge_method": "s256",
		}))
		start := httptest.NewRequest(http.MethodPost, "/sso", &input)
		start.Header.Set("Content-Type", "application/json")
		started := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(started, start)
		require.Equal(t, http.StatusOK, started.Code, started.Body.String())
		var login SingleSignOnResponse
		require.NoError(t, json.Unmarshal(started.Body.Bytes(), &login))
		redirect, err := url.Parse(login.URL)
		require.NoError(t, err)
		idpRequest, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest(http.MethodGet, login.URL, nil))
		require.NoError(t, err)
		require.NoError(t, xml.Unmarshal(idpRequest.RequestBuffer, &idpRequest.Request))
		idpRequest.ServiceProviderMetadata = sp.Metadata()
		idpRequest.SPSSODescriptor = &saml.SPSSODescriptor{}
		idpRequest.ACSEndpoint = &saml.IndexedEndpoint{Location: sp.AcsURL.String()}
		require.NoError(t, (saml.DefaultAssertionMaker{}).MakeAssertion(idpRequest, &saml.Session{
			ID: "idp-demo-session", Index: "idp-demo-session", CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour),
			NameID: "okta-person-1", NameIDFormat: string(saml.PersistentNameIDFormat), UserEmail: f.user.GetEmail(),
			CustomAttributes: []saml.Attribute{{Name: "email", Values: []saml.AttributeValue{{Value: f.user.GetEmail()}}}},
		}))
		idpRequest.Assertion.AuthnStatements[0].SessionNotOnOrAfter = notAfter
		require.NoError(t, idpRequest.MakeResponse())
		document := etree.NewDocument()
		document.SetRoot(idpRequest.ResponseEl)
		responseXML, err := document.WriteToBytes()
		require.NoError(t, err)
		if tamper {
			responseXML = bytes.ReplaceAll(responseXML, []byte("alice@example.test"), []byte("attacker@example.test"))
		}
		form := url.Values{"RelayState": {redirect.Query().Get("RelayState")}, "SAMLResponse": {base64.StdEncoding.EncodeToString(responseXML)}}
		acs := httptest.NewRequest(http.MethodPost, sp.AcsURL.String(), strings.NewReader(form.Encode()))
		acs.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, acs)
		return w
	}
}

func (ts *SSOTestSuite) TestSCIMSAMLSignedACSUsesProvisionedIdentity() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	assertion := ts.signedSAMLPKCE(f, ts.Config.SiteURL, nil)
	for attempt := 0; attempt < 2; attempt++ {
		acs := assertion(false)
		require.Equal(t, http.StatusFound, acs.Code, acs.Body.String()+acs.Header().Get("Location"))
		redirect, err := url.Parse(acs.Header().Get("Location"))
		require.NoError(t, err)
		require.Empty(t, redirect.Query().Get("error_code"))
		code := redirect.Query().Get("code")
		require.NotEmpty(t, code)
		flow, err := models.FindFlowStateByAuthCode(ts.API.db, code)
		require.NoError(t, err)
		require.Equal(t, "sso:"+f.provider.ID.String(), flow.ProviderType)
		require.Equal(t, f.user.ID, *flow.UserID)
		exchanged := ts.scimTokenRequest("pkce", map[string]string{"auth_code": code, "code_verifier": signedSAMLVerifier})
		require.Equal(t, http.StatusOK, exchanged.Code, exchanged.Body.String())
		var session AccessTokenResponse
		require.NoError(t, json.Unmarshal(exchanged.Body.Bytes(), &session))
		require.Equal(t, f.user.ID, session.User.ID)
		require.NotEmpty(t, session.Token)
	}
	tampered := assertion(true)
	invalid, err := url.Parse(tampered.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, apierrors.ErrorCodeValidationFailed, invalid.Query().Get("error_code"), "the fixture must exercise actual signature verification")
	ts.setSCIMSAMLEligibility(f, false)
	denied := assertion(false)
	blocked, err := url.Parse(denied.Header().Get("Location"))
	require.NoError(t, err)
	require.Equal(t, apierrors.ErrorCodeSAMLSCIMProvisioningRequired, blocked.Query().Get("error_code"))
	require.Empty(t, blocked.Query().Get("code"))
	var count int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM users").First(&count))
	require.Equal(t, 1, count, "first and repeated signed SAML sign-in must never create a competing account")
}

func (ts *SSOTestSuite) TestSCIMSAMLAuthEmailChangeRejectsPKCEAndRefresh() {
	t := ts.T()
	f := ts.provisionSCIMSAMLUser()
	linked := ts.linkSCIMSAMLUser(f)
	request := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
	issued, err := ts.API.issueRefreshToken(request, http.Header{}, ts.API.db, linked, models.SSOSAML, models.GrantParams{SAMLProviderID: &f.provider.ID})
	require.NoError(t, err)
	verifier := "email-change-scim-saml-pkce-verifier-with-enough-entropy"
	digest := sha256.Sum256([]byte(verifier))
	flow, err := models.NewFlowState(models.FlowStateParams{
		ProviderType: "sso:" + f.provider.ID.String(), AuthenticationMethod: models.SSOSAML,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "s256",
	})
	require.NoError(t, err)
	code := "scim-saml-email-change-code"
	flow.AuthCode = &code
	flow.UserID = &linked.ID
	now := time.Now()
	flow.AuthCodeIssuedAt = &now
	require.NoError(t, ts.API.db.Create(flow))
	// Simulate a completed Auth email update before the provisioning profile
	// changes. The cached eligibility bit remains true, but its email proof is old.
	require.NoError(t, ts.API.db.RawQuery("UPDATE users SET email='changed@example.test' WHERE id=?", linked.ID).Exec())
	for grant, body := range map[string]map[string]string{
		"pkce":          {"auth_code": code, "code_verifier": verifier},
		"refresh_token": {"refresh_token": issued.RefreshToken},
	} {
		denied := ts.scimTokenRequest(grant, body)
		require.Equal(t, http.StatusForbidden, denied.Code, denied.Body.String())
		require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSCIMProvisioningRequired)
		require.NotContains(t, denied.Body.String(), "access_token")
	}
	var sessions int
	require.NoError(t, ts.API.db.RawQuery("SELECT count(*) FROM sessions WHERE user_id=?", linked.ID).First(&sessions))
	require.Equal(t, 1, sessions, "refused PKCE must not mint another session")
	require.NoError(t, ts.API.db.RawQuery("UPDATE users SET email='alice@example.test' WHERE id=?", linked.ID).Exec())
	exchanged := ts.scimTokenRequest("pkce", map[string]string{"auth_code": code, "code_verifier": verifier})
	require.Equal(t, http.StatusOK, exchanged.Code, exchanged.Body.String())
	refreshed := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusOK, refreshed.Code, refreshed.Body.String())
}
