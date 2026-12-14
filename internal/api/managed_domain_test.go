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
	create(`CREATE TABLE public.af_managed_domain (provider uuid, deadline timestamptz, logout_before timestamptz)`,
		"DROP TABLE public.af_managed_domain")
	create(`CREATE FUNCTION public.af_managed_session_policy(uuid, uuid)
		RETURNS TABLE (allowed boolean, expires_at timestamptz) LANGUAGE SQL AS $$
		WITH policy AS (SELECT * FROM public.af_managed_domain FOR SHARE NOWAIT)
		SELECT ($2 IS NOT NULL OR d.deadline IS NULL)
		    AND (d.deadline IS NULL OR d.deadline > clock_timestamp())
		    AND ($2 IS NULL OR d.logout_before IS NULL OR s.created_at > d.logout_before)
		    AND (d.provider IS NULL OR p.sso_provider_id IS NOT DISTINCT FROM d.provider), d.deadline
		FROM (SELECT 1) t LEFT JOIN policy d ON true
		LEFT JOIN auth.sessions s ON s.user_id = $1 AND s.id = $2
		LEFT JOIN auth.sso_scim_sessions p ON p.session_id = s.id $$`,
		"DROP FUNCTION public.af_managed_session_policy(uuid, uuid)")
	create(`CREATE FUNCTION public.af_managed_sso_route(text) RETURNS uuid LANGUAGE SQL AS $$
		SELECT provider FROM public.af_managed_domain WHERE $1 = 'example.test' $$`,
		"DROP FUNCTION public.af_managed_sso_route(text)")
	create(`CREATE FUNCTION public.af_managed_provider_in_use(uuid) RETURNS boolean LANGUAGE SQL AS $$
		SELECT EXISTS (SELECT FROM public.af_managed_domain WHERE provider = $1) $$`,
		"DROP FUNCTION public.af_managed_provider_in_use(uuid)")
}

// Hold the same conflicting row lock as a concurrent Cloud policy update.
func withManagedPolicyLock(t *testing.T, db *storage.Connection, check func()) {
	t.Helper()
	require.NoError(t, db.Transaction(func(tx *storage.Connection) error {
		if err := tx.RawQuery("SELECT FROM public.af_managed_domain FOR UPDATE").Exec(); err != nil {
			return err
		}
		check()
		return nil
	}))
}

func requirePolicyBusy(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	require.Equal(t, http.StatusServiceUnavailable, w.Code)
	require.Equal(t, "1", w.Header().Get("Retry-After"))
	require.NotContains(t, w.Body.String(), "af_managed_domain")
	require.NotContains(t, w.Body.String(), "Invalid Refresh Token")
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
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider, deadline) VALUES (?, ?)", f.provider.ID, deadline).Exec())
	denied := password()
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSSORequired)
	require.Contains(t, currentUser(old.Token).Body.String(), apierrors.ErrorCodeSessionExpired)
	deniedRefresh := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": old.RefreshToken})
	require.Equal(t, http.StatusBadRequest, deniedRefresh.Code)
	require.Contains(t, deniedRefresh.Body.String(), apierrors.ErrorCodeSessionExpired)
	require.Contains(t, deniedRefresh.Body.String(), "Invalid Refresh Token")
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
	withManagedPolicyLock(t, db, func() {
		requirePolicyBusy(t, currentUser(issued.Token))
		requirePolicyBusy(t, ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken}))
	})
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
	// Cloud returns both allowed=false and the expired deadline in this case.
	_, err = ts.API.issueRefreshToken(req, http.Header{}, db, user, models.SSOSAML, models.GrantParams{SAMLProviderID: &provider.ID})
	var expired *HTTPError
	require.ErrorAs(t, err, &expired)
	require.Equal(t, apierrors.ErrorCodeSessionExpired, expired.ErrorCode)
	req.Header.Set("Authorization", "Bearer "+issued.Token)
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	require.Equal(t, http.StatusForbidden, w.Code)
	require.Contains(t, w.Body.String(), apierrors.ErrorCodeSessionExpired)
	refused := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": issued.RefreshToken})
	require.Equal(t, http.StatusBadRequest, refused.Code)
	require.Contains(t, refused.Body.String(), apierrors.ErrorCodeSessionExpired)
	require.Contains(t, refused.Body.String(), "Invalid Refresh Token")
}

func (ts *SSOTestSuite) TestManagedDomainLogoutCutoff() {
	t, db := ts.T(), ts.API.db
	provider, user := ts.createLegacySAMLUser()
	installManagedDomainFixture(t, db)
	signIn := func() *AccessTokenResponse {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", nil)
		token, err := ts.API.issueRefreshToken(req, http.Header{}, db, user, models.SSOSAML, models.GrantParams{SAMLProviderID: &provider.ID})
		require.NoError(t, err)
		return token
	}
	old := signIn()
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (logout_before) VALUES (clock_timestamp())").Exec())
	fresh := signIn()
	for _, tc := range []struct {
		token                     *AccessTokenResponse
		userStatus, refreshStatus int
	}{
		{old, http.StatusForbidden, http.StatusBadRequest},
		{fresh, http.StatusOK, http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, "/user", nil)
		req.Header.Set("Authorization", "Bearer "+tc.token.Token)
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		require.Equal(t, tc.userStatus, w.Code)
		refresh := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": tc.token.RefreshToken})
		require.Equal(t, tc.refreshStatus, refresh.Code)
	}
}

func (ts *SignupTestSuite) TestManagedDomainAutoConfirmSignup() {
	t, db := ts.T(), ts.API.db
	original := ts.Config.Mailer.Autoconfirm
	ts.Config.Mailer.Autoconfirm = true
	t.Cleanup(func() { ts.Config.Mailer.Autoconfirm = original })
	signUp := func(email string) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(map[string]string{"email": email, "password": "test-password"})
		require.NoError(t, err)
		req := httptest.NewRequest(http.MethodPost, "/signup", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		ts.API.handler.ServeHTTP(w, req)
		return w
	}

	// Standalone signup historically persists the account even when a custom
	// hook refuses the subsequent login. Retain the original commit boundary.
	originalHook := ts.Config.Hook.CustomAccessToken
	t.Cleanup(func() { ts.Config.Hook.CustomAccessToken = originalHook })
	require.NoError(t, db.RawQuery(`CREATE FUNCTION auth.test_signup_hook(event jsonb) RETURNS jsonb LANGUAGE SQL AS $$
		SELECT '{"error":{"http_code":403,"message":"Login denied by hook"}}'::jsonb $$`).Exec())
	t.Cleanup(func() { require.NoError(t, db.RawQuery("DROP FUNCTION auth.test_signup_hook(jsonb)").Exec()) })
	ts.Config.Hook.CustomAccessToken.Enabled = true
	ts.Config.Hook.CustomAccessToken.URI = "pg-functions://postgres/auth/test_signup_hook"
	require.NoError(t, ts.Config.Hook.CustomAccessToken.PopulateExtensibilityPoint())
	require.Equal(t, http.StatusForbidden, signUp("standalone@example.test").Code)
	_, err := models.FindUserByEmailAndAudience(db, "standalone@example.test", ts.Config.JWT.Aud)
	require.NoError(t, err)
	ts.Config.Hook.CustomAccessToken = originalHook

	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", uuid.Must(uuid.NewV4())).Exec())
	const email = "signup@example.test"
	withManagedPolicyLock(t, db, func() { requirePolicyBusy(t, signUp(email)) })
	denied := signUp(email)
	require.Equal(t, http.StatusForbidden, denied.Code)
	require.Contains(t, denied.Body.String(), apierrors.ErrorCodeSAMLSSORequired)
	_, err = models.FindUserByEmailAndAudience(db, email, ts.Config.JWT.Aud)
	require.True(t, models.IsNotFoundError(err))

	// A policy that only limits duration permits a new password account.
	require.NoError(t, db.RawQuery("UPDATE public.af_managed_domain SET provider = NULL, deadline = now() + interval '5 minutes'").Exec())
	allowed := signUp(email)
	require.Equal(t, http.StatusOK, allowed.Code)
	var token AccessTokenResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &token))
	require.NotEmpty(t, token.Token)
	require.Positive(t, token.ExpiresIn)
	require.LessOrEqual(t, token.ExpiresIn, 300)
}

func (ts *ExternalTestSuite) TestManagedDomainImplicitOAuth() {
	t, db := ts.T(), ts.API.db
	originalURL := ts.Config.External.Github.URL
	t.Cleanup(func() { ts.Config.External.Github.URL = originalURL })
	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", uuid.Must(uuid.NewV4())).Exec())
	emails := `[{"email":"oauth@example.test","primary":true,"verified":true}]`
	var tokenCount, userCount int
	server := GitHubTestSignupSetup(ts, &tokenCount, &userCount, "authcode", emails)
	defer server.Close()
	redirect := performAuthorization(ts, "github", "authcode", "")
	require.Equal(t, "access_denied", redirect.Query().Get("error"))
	require.Equal(t, apierrors.ErrorCodeSAMLSSORequired, redirect.Query().Get("error_code"))
	require.NotContains(t, redirect.Fragment, "access_token")
	_, err := models.FindUserByEmailAndAudience(db, "oauth@example.test", ts.Config.JWT.Aud)
	require.True(t, models.IsNotFoundError(err))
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
	withManagedPolicyLock(t, f.api.db, func() {
		busy := f.exchange(t, f.api, f.subject(t, nil), f.secret, nil)
		requirePolicyBusy(t, busy)
		require.Contains(t, busy.Body.String(), "temporarily_unavailable")
	})
	allowed := f.exchange(t, f.api, f.subject(t, nil), f.secret, nil)
	require.Equal(t, http.StatusOK, allowed.Code)
	var result exchangeResponse
	require.NoError(t, json.Unmarshal(allowed.Body.Bytes(), &result))
	require.Positive(t, result.ExpiresIn)
	require.LessOrEqual(t, result.ExpiresIn, int64(45))
}
