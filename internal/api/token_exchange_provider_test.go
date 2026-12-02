package api

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/golang-jwt/jwt/v5"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/provider"
	"github.com/supabase/auth/internal/models"
)

func entraTestKeySet(t *testing.T, kid string, key *rsa.PrivateKey) JwksResponse {
	t.Helper()
	pub, err := jwk.FromRaw(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, pub.Set("kid", kid))
	return JwksResponse{Keys: []jwk.Key{pub}}
}

func entraTestClient(handler http.HandlerFunc) *http.Client {
	return &http.Client{Transport: exchangeTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Result(), nil
	})}
}

func TestTokenExchangeAfterCustomOIDCSignIn(t *testing.T) {
	f := newUnlinkedExchangeFixture(t)
	connection, err := models.FindCustomOAuthProviderByIdentifier(f.api.db, f.api.config.TokenExchange.Provider)
	require.NoError(t, err)
	issuer := f.api.exchange.entra.Issuer()
	idToken := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"iss": issuer, "aud": connection.ClientID, "sub": "pairwise-login-subject",
		"exp": time.Now().Add(time.Minute).Unix(), "tid": f.tenant, "oid": f.oid,
		"email": f.user.GetEmail(), "xms_edov": true,
	})
	idToken.Header["kid"] = "upstream-key"
	signedIDToken, err := idToken.SignedString(f.entra)
	require.NoError(t, err)
	keys := entraTestKeySet(t, "upstream-key", f.entra)
	client := entraTestClient(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.String() {
		case issuer + "/.well-known/openid-configuration":
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
				"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
				"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
			}))
		case issuer + "/token":
			assert.Equal(t, "test-code", r.FormValue("code"))
			assert.NoError(t, json.NewEncoder(w).Encode(map[string]string{
				"access_token": "provider-login-token", "token_type": "Bearer", "id_token": signedIDToken,
			}))
		case issuer + "/keys":
			assert.NoError(t, json.NewEncoder(w).Encode(keys))
		default:
			http.NotFound(w, r)
		}
	})
	ctx := oidc.ClientContext(t.Context(), client)
	redirect := func(path string) *url.URL {
		t.Helper()
		w := httptest.NewRecorder()
		r := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		f.api.handler.ServeHTTP(w, r)
		require.Equal(t, http.StatusFound, w.Code, w.Body.String())
		location, err := w.Result().Location()
		require.NoError(t, err)
		return location
	}
	authorization := redirect("/authorize?provider=" + url.QueryEscape(connection.Identifier))
	state := authorization.Query().Get("state")
	require.NotEmpty(t, state)
	callback := redirect("/callback?" + url.Values{"state": {state}, "code": {"test-code"}}.Encode())
	fragment, err := url.ParseQuery(callback.Fragment)
	require.NoError(t, err)
	require.NotEmpty(t, fragment.Get("access_token"), callback.Query().Get("error_description"))
	login, err := f.api.parseJWTClaims(fragment.Get("access_token"), httptest.NewRequest(http.MethodGet, "/user", nil))
	require.NoError(t, err)
	require.Equal(t, f.user.ID.String(), getClaims(login).Subject)

	delegation := f.subject(t, jwt.MapClaims{"sub": "pairwise-resource-subject"})
	w := f.exchange(t, f.api, delegation, f.secret, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var grant exchangeResponse
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &grant))
	token, err := jwt.Parse(grant.AccessToken, func(*jwt.Token) (any, error) { return f.public, nil }, jwt.WithAudience(f.audience))
	require.NoError(t, err)
	subject, err := token.Claims.GetSubject()
	require.NoError(t, err)
	require.Equal(t, getClaims(login).Subject, subject)
}

func TestTokenExchangeRecoversAfterEntraKeyRotation(t *testing.T) {
	f := newExchangeFixture(t)
	rotated, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	originalKeys := entraTestKeySet(t, "upstream-key", f.entra)
	rotatedKeys := entraTestKeySet(t, "rotated-upstream-key", rotated)
	var fetches atomic.Int32
	client := entraTestClient(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch fetches.Add(1) {
		case 1:
			assert.NoError(t, json.NewEncoder(w).Encode(originalKeys))
		case 2:
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			assert.NoError(t, json.NewEncoder(w).Encode(rotatedKeys))
		}
	})
	f.api.exchange.entra = provider.NewEntraAccessTokens(f.tenant, client)
	original := f.subject(t, nil)
	w := f.exchange(t, f.api, original, f.secret, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())

	delegation := f.subjectWithKey(t, nil, "rotated-upstream-key", rotated)
	w = f.exchange(t, f.api, delegation, f.secret, nil)
	require.Equal(t, http.StatusServiceUnavailable, w.Code, w.Body.String())
	require.Contains(t, w.Body.String(), "temporarily_unavailable")
	require.NotEmpty(t, w.Header().Get("Retry-After"))
	w = f.exchange(t, f.api, original, f.secret, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.EqualValues(t, 2, fetches.Load(), "the cached key still serves existing delegations")

	w = f.exchange(t, f.api, delegation, f.secret, nil)
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	require.EqualValues(t, 3, fetches.Load(), "the verifier fetched the restored upstream key set")
}
