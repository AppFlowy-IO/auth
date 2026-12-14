package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"time"

	"github.com/gobwas/glob"
	"github.com/gofrs/uuid"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
)

func (ts *SSOTestSuite) managedSAMLCode() (map[string]string, time.Time) {
	t, db := ts.T(), ts.API.db
	t.Helper()
	f := ts.provisionSCIMSAMLUser()
	installManagedDomainFixture(t, db)
	deadline := time.Now().UTC().Truncate(time.Second).Add(time.Minute)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider, deadline) VALUES (?, ?)", f.provider.ID, deadline.Add(time.Hour)).Exec())

	acs := ts.signedSAMLPKCE(f, ts.Config.SiteURL, &deadline)(false)
	require.Equal(t, http.StatusFound, acs.Code)
	redirect, err := url.Parse(acs.Header().Get("Location"))
	require.NoError(t, err)
	code := redirect.Query().Get("code")
	require.NotEmpty(t, code)
	return map[string]string{"auth_code": code, "code_verifier": signedSAMLVerifier}, deadline
}

func (ts *SSOTestSuite) TestManagedDomainSignedSAMLDeadline() {
	t, db := ts.T(), ts.API.db
	params, deadline := ts.managedSAMLCode()
	// The signed assertion is gone by the time the browser redeems this code.
	exchange := ts.scimTokenRequest("pkce", params)
	require.Equal(t, http.StatusOK, exchange.Code)
	check := func(w *httptest.ResponseRecorder) AccessTokenResponse {
		t.Helper()
		var response AccessTokenResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &response))
		require.Equal(t, deadline.Unix(), response.ExpiresAt)
		require.Positive(t, response.ExpiresIn)
		require.LessOrEqual(t, response.ExpiresIn, 60)
		ctx, err := ts.API.parseJWTClaims(response.Token, httptest.NewRequest(http.MethodGet, "/user", nil))
		require.NoError(t, err)
		require.Equal(t, deadline.Unix(), getClaims(ctx).ExpiresAt.Unix())
		id, err := uuid.FromString(getClaims(ctx).SessionId)
		require.NoError(t, err)
		session, err := models.FindSessionByID(db, id, false)
		require.NoError(t, err)
		require.NotNil(t, session.NotAfter)
		require.True(t, deadline.Equal(*session.NotAfter))
		return response
	}
	first := check(exchange)
	refresh := ts.scimTokenRequest("refresh_token", map[string]string{"refresh_token": first.RefreshToken})
	require.Equal(t, http.StatusOK, refresh.Code)
	check(refresh)
}

func (ts *SSOTestSuite) TestManagedDomainSAMLDeadlineBeforeExchange() {
	t := ts.T()
	params, deadline := ts.managedSAMLCode()

	// Leave the authorization code valid while the IdP session reaches its limit.
	ts.API.tokenService.SetTimeFunc(func() time.Time { return deadline })
	t.Cleanup(func() { ts.API.tokenService.SetTimeFunc(ts.API.Now) })
	result := ts.scimTokenRequest("pkce", params)
	require.Equal(t, http.StatusBadRequest, result.Code)
	require.Contains(t, result.Body.String(), apierrors.ErrorCodeSessionExpired)
	require.NotContains(t, result.Body.String(), "access_token")
}

func (ts *SSOTestSuite) TestManagedDomainSAMLBusyCallback() {
	t, db := ts.T(), ts.API.db
	f := ts.provisionSCIMSAMLUser()
	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", f.provider.ID).Exec())
	signIn := ts.signedSAMLPKCE(f, ts.Config.SiteURL, nil)
	withManagedPolicyLock(t, db, func() {
		result := signIn(false)
		require.Equal(t, http.StatusSeeOther, result.Code)
		location, err := url.Parse(result.Header().Get("Location"))
		require.NoError(t, err)
		require.Equal(t, "temporarily_unavailable", location.Query().Get("error"))
		require.Empty(t, location.Query().Get("code"))
		require.Empty(t, location.Fragment)
	})
	require.Equal(t, http.StatusFound, signIn(false).Code)
}

func (ts *SSOTestSuite) TestManagedDomainSAMLErrorCallback() {
	t, db := ts.T(), ts.API.db
	f := ts.provisionSCIMSAMLUser()
	installManagedDomainFixture(t, db)
	require.NoError(t, db.RawQuery("INSERT INTO public.af_managed_domain (provider) VALUES (?)", uuid.Must(uuid.NewV4())).Exec())

	site, allowed := ts.Config.SiteURL, ts.Config.URIAllowListMap
	t.Cleanup(func() { ts.Config.SiteURL, ts.Config.URIAllowListMap = site, allowed })
	const callback = "https://web.example.test/callback?state=browser"
	ts.Config.SiteURL = "appflowy-flutter://login"
	ts.Config.URIAllowListMap = map[string]glob.Glob{callback: glob.MustCompile(callback)}
	check := func(w *httptest.ResponseRecorder, wantURL, wantCode string) {
		t.Helper()
		require.Equal(t, http.StatusSeeOther, w.Code)
		location, err := url.Parse(w.Header().Get("Location"))
		require.NoError(t, err)
		q := location.Query()
		require.Equal(t, wantCode, q.Get("error_code"))
		require.Empty(t, q.Get("code"))
		q.Del("error")
		q.Del("error_code")
		q.Del("error_description")
		location.RawQuery = q.Encode()
		require.Equal(t, wantURL, location.String())
	}

	check(ts.signedSAMLPKCE(f, callback, nil)(false), callback, apierrors.ErrorCodeSAMLSSORequired)
	check(ts.signedSAMLPKCE(f, "https://other.example.test/callback", nil)(false), ts.Config.SiteURL, apierrors.ErrorCodeSAMLSSORequired)

	// The IdP may send a URL directly as RelayState. Without a stored relay
	// even an allow-listed URL must not replace the legacy error destination.
	form := url.Values{"RelayState": {callback}}
	req := httptest.NewRequest(http.MethodPost, "/sso/saml/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	check(w, ts.Config.SiteURL, apierrors.ErrorCodeValidationFailed)
}
