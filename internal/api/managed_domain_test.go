package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
	"github.com/supabase/auth/internal/storage"
)

// The auth test database normally has no Cloud schema. Exercise the function
// contract against actual sessions, using CREATE (never CREATE OR REPLACE) so an
// unexpected existing installation cannot be overwritten by a fixture.
func installManagedDomainFixture(t *testing.T, db *storage.Connection) {
	t.Helper()
	create := func(statement, cleanup string) {
		t.Helper()
		require.NoError(t, db.RawQuery(statement).Exec())
		t.Cleanup(func() { require.NoError(t, db.RawQuery(cleanup).Exec()) })
	}
	create(`CREATE TABLE public.af_managed_domain (provider uuid, deadline timestamptz)`,
		"DROP TABLE public.af_managed_domain")
	create(`CREATE FUNCTION public.af_managed_session_policy(uuid, uuid)
		RETURNS TABLE (allowed boolean, expires_at timestamptz) LANGUAGE SQL AS $$
		SELECT d.provider IS NULL OR EXISTS (
			SELECT FROM auth.sso_scim_sessions p JOIN auth.sessions s ON s.id = p.session_id
			WHERE s.user_id = $1 AND s.id = $2 AND p.sso_provider_id = d.provider
		), d.deadline FROM public.af_managed_domain d $$`,
		"DROP FUNCTION public.af_managed_session_policy(uuid, uuid)")
	create(`CREATE FUNCTION public.af_managed_sso_route(text) RETURNS uuid LANGUAGE SQL AS $$
		SELECT provider FROM public.af_managed_domain WHERE $1 = 'example.test' $$`,
		"DROP FUNCTION public.af_managed_sso_route(text)")
	create(`CREATE FUNCTION public.af_managed_provider_in_use(uuid) RETURNS boolean LANGUAGE SQL AS $$
		SELECT EXISTS (SELECT FROM public.af_managed_domain WHERE provider = $1) $$`,
		"DROP FUNCTION public.af_managed_provider_in_use(uuid)")
}

func (ts *SSOTestSuite) TestManagedDomainContractUpgrade() {
	t, db := ts.T(), ts.API.db
	_, user := ts.createLegacySAMLUser()

	// A standalone database has no managed-domain contract. It must not
	// apply additional policy deadlines to existing SAML sessions.
	deadline := time.Now().Add(time.Minute)
	session := &models.Session{UserID: user.ID, NotAfter: &deadline}
	policy, err := models.CheckManagedSession(db, user.ID, session)
	require.NoError(t, err)
	require.True(t, policy.Allowed)
	require.Nil(t, policy.ExpiresAt)

	// An incomplete installation must not be mistaken for a standalone one.
	require.NoError(t, db.RawQuery("CREATE TABLE public.af_managed_domain (domain text)").Exec())
	t.Cleanup(func() { require.NoError(t, db.RawQuery("DROP TABLE public.af_managed_domain").Exec()) })
	_, err = models.CheckManagedSession(db, user.ID, session)
	require.ErrorContains(t, err, "incomplete managed domain policy")
}

func (ts *SSOTestSuite) TestManagedDomainSessionPolicy() {
	t, db := ts.T(), ts.API.db
	f := ts.provisionSCIMSAMLUser()
	user := ts.linkSCIMSAMLUser(f)
	require.NoError(t, user.SetPassword(t.Context(), "fixture-password", false, "", ""))
	require.NoError(t, db.UpdateOnly(user, "encrypted_password"))
	password := func() *httptest.ResponseRecorder {
		return ts.scimTokenRequest("password", map[string]string{"email": user.GetEmail(), "password": "fixture-password"})
	}
	currentUser := func(access string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/user", nil)
		req.Header.Set("Authorization", "Bearer "+access)
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}
	countSessions := func() int {
		t.Helper()
		var count int
		require.NoError(t, db.RawQuery("SELECT count(*) FROM sessions WHERE user_id = ?", user.ID).First(&count))
		return count
	}

	// Standalone, then a rolling upgrade on the same connection pool.
	initial := password()
	require.Equal(t, http.StatusOK, initial.Code)
	var old AccessTokenResponse
	require.NoError(t, json.Unmarshal(initial.Body.Bytes(), &old))
	require.Equal(t, http.StatusOK, currentUser(old.Token).Code)
	installManagedDomainFixture(t, db)
	deadline := time.Now().UTC().Truncate(time.Second).Add(2 * time.Minute)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain VALUES (?, ?)", f.provider.ID, deadline).Exec())
	denied := password()
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSSORequired)
	require.Contains(t, currentUser(old.Token).Body.String(), apierrors.ErrorCodeSessionExpired)
	require.Contains(t, ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": old.RefreshToken}).Body.String(), apierrors.ErrorCodeSessionExpired)
	require.Equal(t, 1, countSessions(), "refused sign-in must roll back its session")

	req := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
	params := models.GrantParams{SAMLProviderID: &f.provider.ID}
	issued, err := ts.API.issueRefreshToken(req, http.Header{}, db, user, models.SSOSAML, params)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, currentUser(issued.Token).Code)
	require.Equal(t, deadline.Unix(), issued.ExpiresAt)
	ctx, err := ts.API.parseJWTClaims(issued.Token, req)
	require.NoError(t, err)
	require.Equal(t, deadline.Unix(), getClaims(ctx).ExpiresAt.Unix())
	require.Positive(t, issued.ExpiresIn)
	require.LessOrEqual(t, issued.ExpiresIn, 120)
	id := ts.samlCompatibilitySessionID(issued.Token)
	session, err := models.FindSessionByID(db, id, false)
	require.NoError(t, err)
	require.NotNil(t, session.NotAfter)
	require.True(t, session.NotAfter.Equal(deadline))

	// Increasing the policy duration does not renew an existing deadline.
	require.NoError(t, db.RawQuery("UPDATE public.af_managed_domain SET deadline = deadline + interval '1 hour'").Exec())
	refreshed := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusOK, refreshed.Code)
	var next AccessTokenResponse
	require.NoError(t, json.Unmarshal(refreshed.Body.Bytes(), &next))
	require.Equal(t, issued.ExpiresAt, next.ExpiresAt)
	ctx, err = ts.API.parseJWTClaims(next.Token, req)
	require.NoError(t, err)
	require.Equal(t, deadline.Unix(), getClaims(ctx).ExpiresAt.Unix())
	require.Equal(t, http.StatusOK, currentUser(next.Token).Code)

	// A shorter upstream SAML limit wins as well.
	earlier := deadline.Add(-time.Minute)
	params.SessionNotAfter = &earlier
	shorter, err := ts.API.issueRefreshToken(req, http.Header{}, db, user, models.SSOSAML, params)
	require.NoError(t, err)
	require.Equal(t, earlier.Unix(), shorter.ExpiresAt)

	require.NoError(t, db.RawQuery("UPDATE public.af_managed_domain SET provider = ?", uuid.Must(uuid.NewV4())).Exec())
	_, err = ts.API.issueRefreshToken(req, http.Header{}, db, user, models.SSOSAML, params)
	require.ErrorContains(t, err, "SAML provider")
	require.Contains(t, currentUser(next.Token).Body.String(), apierrors.ErrorCodeSessionExpired)
	require.Contains(t, ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": next.RefreshToken}).Body.String(), apierrors.ErrorCodeSessionExpired)
}

func (ts *SSOTestSuite) TestManagedDomainPKCEWithoutSCIM() {
	t, db := ts.T(), ts.API.db
	provider, user := ts.createLegacySAMLUser()
	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", uuid.Must(uuid.NewV4())).Exec())
	verifier := "managed-domain-authorization-code-test-verifier"
	digest := sha256.Sum256([]byte(verifier))
	flow, err := models.NewFlowState(models.FlowStateParams{
		ProviderType: "sso:" + provider.ID.String(), AuthenticationMethod: models.SSOSAML,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(digest[:]), CodeChallengeMethod: "s256",
	})
	require.NoError(t, err)
	code, now := uuid.Must(uuid.NewV4()).String(), time.Now()
	flow.AuthCode, flow.AuthCodeIssuedAt, flow.UserID = &code, &now, &user.ID
	require.NoError(t, db.Create(flow))
	params := map[string]string{"auth_code": code, "code_verifier": verifier}
	denied := ts.scimTokenRequest("pkce", params)
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSSORequired)
	require.NoError(t, db.RawQuery("UPDATE public.af_managed_domain SET provider = ?", provider.ID).Exec())
	allowed := ts.scimTokenRequest("pkce", params)
	require.Equal(t, http.StatusOK, allowed.Code)
	var issued AccessTokenResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &issued))
	// Expiring the managed session must also affect an already-issued token.
	require.NoError(t, db.RawQuery("UPDATE public.af_managed_domain SET deadline = now() - interval '1 minute'").Exec())
	req := httptest.NewRequest(http.MethodGet, "/user", nil)
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), apierrors.ErrorCodeSessionExpired)
	refused := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusBadRequest, refused.Code)
	require.Contains(t, refused.Body.String(), apierrors.ErrorCodeSessionExpired)
}

func (ts *SSOTestSuite) TestManagedDomainProviderSelectionAndRemoval() {
	t, db := ts.T(), ts.API.db
	post := func(method, path string, params any, admin bool) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(params)
		require.NoError(t, err)
		req := httptest.NewRequest(method, path, bytes.NewReader(body))
		if admin {
			req.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
		}
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}
	const providers = "/admin/sso/providers"
	create := func(name string, domains ...string) uuid.UUID {
		t.Helper()
		res := post(http.MethodPost, providers, map[string]any{
			"type": "saml", "metadata_xml": validSAMLIDPMetadata("https://accounts.google.com/o/saml2?idpid=" + name), "domains": domains,
		}, true)
		require.Equal(t, http.StatusCreated, res.Code)
		var provider struct{ ID uuid.UUID }
		require.NoError(t, json.Unmarshal(res.Body.Bytes(), &provider))
		return provider.ID
	}
	primary := create("PRIMARY")
	legacy := create("LEGACY", "example.test", "other.test")
	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", primary).Exec())
	for _, tc := range []struct {
		request map[string]string
		target  string
	}{
		{map[string]string{"domain": "EXAMPLE.test"}, "PRIMARY"},
		{map[string]string{"domain": "other.test"}, "LEGACY"},
		{map[string]string{"provider_id": legacy.String()}, "LEGACY"},
	} {
		res := post(http.MethodPost, "/sso", tc.request, false)
		require.Equal(t, http.StatusSeeOther, res.Code)
		require.Contains(t, res.Header().Get("Location"), "idpid="+tc.target)
	}

	path := providers + "/" + primary.String()
	require.Equal(t, http.StatusConflict, post(http.MethodPut, path, map[string]bool{"disabled": true}, true).Code)
	require.Equal(t, http.StatusConflict, post(http.MethodDelete, path, nil, true).Code)
	require.NoError(t, db.RawQuery("DELETE FROM public.af_managed_domain").Exec())
	require.Equal(t, http.StatusOK, post(http.MethodDelete, path, nil, true).Code)
}

func TestManagedDomainDelegation(t *testing.T) {
	f := newExchangeFixture(t)
	installManagedDomainFixture(t, f.api.db)
	require.NoError(t, f.api.db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", uuid.Must(uuid.NewV4())).Exec())
	denied := f.exchange(t, f.api, f.subject(t, nil), f.secret, nil)
	require.Equal(t, http.StatusBadRequest, denied.Code)
	require.Contains(t, denied.Body.String(), "invalid_grant")
	require.NoError(t, f.api.db.RawQuery("UPDATE public.af_managed_domain SET provider = NULL, deadline = now() + interval '45 seconds'").Exec())
	allowed := f.exchange(t, f.api, f.subject(t, nil), f.secret, nil)
	require.Equal(t, http.StatusOK, allowed.Code)
	var result exchangeResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &result))
	require.Positive(t, result.ExpiresIn)
	require.LessOrEqual(t, result.ExpiresIn, int64(45))
}
