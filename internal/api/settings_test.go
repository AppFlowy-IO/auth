package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/conf"
)

func TestSettings_DefaultProviders(t *testing.T) {
	api, _, err := setupAPIForTest()
	require.NoError(t, err)

	// Setup request
	req := httptest.NewRequest(http.MethodGet, "http://localhost/settings", nil)
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	api.handler.ServeHTTP(w, req)
	require.Equal(t, w.Code, http.StatusOK)
	resp := Settings{}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))
	require.Equal(t, 2, resp.SCIMSAMLLinkingVersion,
		"deployment preflight must distinguish a capable binary from a database-only upgrade")

	require.Equal(t, 1, resp.SCIMLoginEmailChangeVersion)
	require.Equal(t, 1, resp.ManagedDomainPolicyVersion)
	p := resp.ExternalProviders

	require.False(t, p.Phone)
	require.True(t, p.Email)
	require.True(t, p.Azure)
	require.True(t, p.Bitbucket)
	require.True(t, p.Discord)
	require.True(t, p.Facebook)
	require.True(t, p.Snapchat)
	require.True(t, p.Notion)
	require.True(t, p.Spotify)
	require.True(t, p.Slack)
	require.True(t, p.SlackOIDC)
	require.True(t, p.Google)
	require.True(t, p.Kakao)
	require.True(t, p.Keycloak)
	require.True(t, p.Linkedin)
	require.True(t, p.LinkedinOIDC)
	require.True(t, p.GitHub)
	require.True(t, p.GitLab)
	require.True(t, p.Twitch)
	require.True(t, p.WorkOS)
	require.True(t, p.Zoom)

}

func TestSettings_EmailDisabled(t *testing.T) {
	api, config, err := setupAPIForTest()
	require.NoError(t, err)

	config.External.Email.Enabled = false

	// Setup request
	req := httptest.NewRequest(http.MethodGet, "http://localhost/settings", nil)
	req.Header.Set("Content-Type", "application/json")

	ctx := context.Background()
	req = req.WithContext(ctx)

	w := httptest.NewRecorder()
	api.handler.ServeHTTP(w, req)
	require.Equal(t, w.Code, http.StatusOK)
	resp := Settings{}
	require.NoError(t, json.NewDecoder(w.Body).Decode(&resp))

	p := resp.ExternalProviders
	require.False(t, p.Email)
}

func TestSettingsSignupWhitelistHook(t *testing.T) {
	const target = "pg-functions:///public/check_signup_whitelist"
	for _, tc := range []struct {
		name, uri, want string
		enabled         bool
	}{
		{"missing", "", "disabled", false},
		{"off", target, "disabled", false},
		{"missing URI", "", "wrong_target", true},
		{"wrong schema", "pg-functions:///other/check_signup_whitelist", "wrong_target", true},
		{"unsupported scheme case", "PG-FUNCTIONS:///public/check_signup_whitelist", "wrong_target", true},
		{"other hook", "https://hooks.example.test/private", "wrong_target", true},
		{"enabled", target, "configured", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &API{config: &conf.GlobalConfiguration{}}
			hook := &api.config.Hook.BeforeUserCreated
			hook.Enabled, hook.URI = tc.enabled, tc.uri
			require.NoError(t, hook.PopulateExtensibilityPoint())
			w := httptest.NewRecorder()
			require.NoError(t, api.Settings(w, httptest.NewRequest(http.MethodGet, "/settings", nil)))
			require.Equal(t, http.StatusOK, w.Code)
			if tc.uri != "" {
				require.NotContains(t, w.Body.String(), tc.uri)
			}
			var body map[string]any
			require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
			require.Equal(t, tc.want, body["signup_whitelist_hook"])
		})
	}
}

func TestSettingsSCIMSAMLAccountRole(t *testing.T) {
	api := &API{config: &conf.GlobalConfiguration{}}
	for _, role := range []string{"authenticated", "employee", ""} {
		api.config.JWT.DefaultGroupName = role
		w := httptest.NewRecorder()
		require.NoError(t, api.Settings(w, httptest.NewRequest(http.MethodGet, "/settings", nil)))
		require.Equal(t, http.StatusOK, w.Code)
		var body map[string]json.RawMessage
		require.NoError(t, json.NewDecoder(w.Body).Decode(&body))
		var advertised string
		require.NoError(t, json.Unmarshal(body["scim_saml_account_role"], &advertised))
		require.Equal(t, role, advertised)
	}
}
