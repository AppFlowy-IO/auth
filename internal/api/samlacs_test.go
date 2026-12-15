package api

import (
	"bytes"
	"compress/flate"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
	"github.com/stretchr/testify/require"
	"github.com/supabase/auth/internal/api/apierrors"
	"github.com/supabase/auth/internal/models"
)

// samlTestIdentityProvider is an identity provider for tests of the Assertion
// Consumer Service. It signs the responses it issues with its own key, the way
// a real identity provider does.
type samlTestIdentityProvider struct {
	EntityID    string
	Key         *rsa.PrivateKey
	Certificate *x509.Certificate
}

func newSAMLTestIdentityProvider(t *testing.T) *samlTestIdentityProvider {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test identity provider"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return &samlTestIdentityProvider{
		EntityID:    "https://idp.example.com/saml/metadata",
		Key:         key,
		Certificate: certificate,
	}
}

func (idp *samlTestIdentityProvider) MetadataXML() string {
	return `<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="` + idp.EntityID + `">` +
		`<md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">` +
		`<md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data>` +
		`<ds:X509Certificate>` + base64.StdEncoding.EncodeToString(idp.Certificate.Raw) + `</ds:X509Certificate>` +
		`</ds:X509Data></ds:KeyInfo></md:KeyDescriptor>` +
		`<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>` +
		`<md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/saml/sso"/>` +
		`</md:IDPSSODescriptor></md:EntityDescriptor>`
}

// samlTestResponse describes a SAML response issued by the test identity
// provider.
type samlTestResponse struct {
	// Destination is the Assertion Consumer Service URL and Audience the
	// entity ID of the service provider.
	Destination string
	Audience    string

	// InResponseTo is the ID of the AuthnRequest being answered. It is left
	// out of the response when empty.
	InResponseTo string

	Email string

	// SignatureMethod is the algorithm the assertion is signed with.
	SignatureMethod string
}

// Response returns a response whose assertion is signed, encoded as the
// SAMLResponse form field of the HTTP-POST binding.
func (idp *samlTestIdentityProvider) Response(t *testing.T, params samlTestResponse) string {
	now := time.Now().UTC()
	timestamp := func(at time.Time) string {
		return at.Format("2006-01-02T15:04:05.000Z")
	}

	id := make([]byte, 10)
	_, err := rand.Read(id)
	require.NoError(t, err)

	inResponseTo := ""
	if params.InResponseTo != "" {
		inResponseTo = ` InResponseTo="` + params.InResponseTo + `"`
	}

	responseXML := fmt.Sprintf(`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_response%x" Version="2.0" IssueInstant="%s" Destination="%s"%s>`, id, timestamp(now), params.Destination, inResponseTo) +
		`<saml:Issuer>` + idp.EntityID + `</saml:Issuer>` +
		`<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>` +
		fmt.Sprintf(`<saml:Assertion xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_assertion%x" Version="2.0" IssueInstant="%s">`, id, timestamp(now)) +
		`<saml:Issuer>` + idp.EntityID + `</saml:Issuer>` +
		`<saml:Subject>` +
		`<saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">` + params.Email + `</saml:NameID>` +
		`<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">` +
		fmt.Sprintf(`<saml:SubjectConfirmationData%s NotOnOrAfter="%s" Recipient="%s"/>`, inResponseTo, timestamp(now.Add(5*time.Minute)), params.Destination) +
		`</saml:SubjectConfirmation>` +
		`</saml:Subject>` +
		fmt.Sprintf(`<saml:Conditions NotBefore="%s" NotOnOrAfter="%s">`, timestamp(now.Add(-5*time.Minute)), timestamp(now.Add(5*time.Minute))) +
		`<saml:AudienceRestriction><saml:Audience>` + params.Audience + `</saml:Audience></saml:AudienceRestriction>` +
		`</saml:Conditions>` +
		fmt.Sprintf(`<saml:AuthnStatement AuthnInstant="%s" SessionIndex="_session">`, timestamp(now)) +
		`<saml:AuthnContext><saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef></saml:AuthnContext>` +
		`</saml:AuthnStatement>` +
		`<saml:AttributeStatement><saml:Attribute Name="email"><saml:AttributeValue>` + params.Email + `</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>` +
		`</saml:Assertion>` +
		`</samlp:Response>`

	doc := etree.NewDocument()
	require.NoError(t, doc.ReadFromString(responseXML))

	assertion := doc.Root().FindElement("./Assertion")
	require.NotNil(t, assertion)

	signingContext := dsig.NewDefaultSigningContext(dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{idp.Certificate.Raw},
		PrivateKey:  idp.Key,
		Leaf:        idp.Certificate,
	}))
	signingContext.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	require.NoError(t, signingContext.SetSignatureMethod(params.SignatureMethod))

	signed, err := signingContext.SignEnveloped(assertion)
	require.NoError(t, err)

	// the schema wants the signature right after the issuer of the assertion
	signature := signed.FindElement("./Signature")
	require.NotNil(t, signature)
	assertion.InsertChildAt(1, signature)

	signedXML, err := doc.WriteToString()
	require.NoError(t, err)

	return base64.StdEncoding.EncodeToString([]byte(signedXML))
}

// samlTestServiceProvider holds what an identity provider knows about GoTrue.
type samlTestServiceProvider struct {
	ProviderID string
	EntityID   string
	AcsURL     string
}

// setupSAMLIdentityProvider registers idp as a SSO provider and reads back the
// service provider metadata an identity provider would be configured with.
func (ts *SSOTestSuite) setupSAMLIdentityProvider(idp *samlTestIdentityProvider) *samlTestServiceProvider {
	body, err := json.Marshal(map[string]interface{}{
		"type":         "saml",
		"metadata_xml": idp.MetadataXML(),
	})
	require.NoError(ts.T(), err)

	req := httptest.NewRequest(http.MethodPost, "http://localhost/admin/sso/providers", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)
	require.Equal(ts.T(), http.StatusCreated, w.Code, w.Body.String())

	var provider struct {
		ID string `json:"id"`
	}
	require.NoError(ts.T(), json.NewDecoder(w.Body).Decode(&provider))
	require.NotEmpty(ts.T(), provider.ID)

	req = httptest.NewRequest(http.MethodGet, "http://localhost/sso/saml/metadata", nil)
	w = httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)
	require.Equal(ts.T(), http.StatusOK, w.Code)

	metadata := saml.EntityDescriptor{}
	require.NoError(ts.T(), xml.Unmarshal(w.Body.Bytes(), &metadata))
	require.Len(ts.T(), metadata.SPSSODescriptors, 1)
	require.NotEmpty(ts.T(), metadata.SPSSODescriptors[0].AssertionConsumerServices)

	return &samlTestServiceProvider{
		ProviderID: provider.ID,
		EntityID:   metadata.EntityID,
		AcsURL:     metadata.SPSSODescriptors[0].AssertionConsumerServices[0].Location,
	}
}

// startSAMLFlow starts a SP initiated flow and returns the ID of the
// AuthnRequest and the RelayState sent to the identity provider.
func (ts *SSOTestSuite) startSAMLFlow(providerID string) (requestID, relayState string) {
	body, err := json.Marshal(map[string]interface{}{
		"provider_id": providerID,
	})
	require.NoError(ts.T(), err)

	req := httptest.NewRequest(http.MethodPost, "http://localhost/sso", bytes.NewBuffer(body))
	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)
	require.Equal(ts.T(), http.StatusSeeOther, w.Code, w.Body.String())

	locationURL, err := url.ParseRequestURI(w.Header().Get("Location"))
	require.NoError(ts.T(), err)
	locationQuery := locationURL.Query()

	// The HTTP-Redirect binding signs the query string up to and including
	// SigAlg. The signature must verify as the RSA-SHA256 it is declared as.
	require.Equal(ts.T(), dsig.RSASHA256SignatureMethod, locationQuery.Get("SigAlg"))

	signedQuery, signatureParam, found := strings.Cut(locationURL.RawQuery, "&Signature=")
	require.True(ts.T(), found)
	signatureBase64, err := url.QueryUnescape(signatureParam)
	require.NoError(ts.T(), err)
	signature, err := base64.StdEncoding.DecodeString(signatureBase64)
	require.NoError(ts.T(), err)

	digest := sha256.Sum256([]byte(signedQuery))
	require.NoError(ts.T(), rsa.VerifyPKCS1v15(ts.Config.SAML.RSAPublicKey, crypto.SHA256, digest[:], signature))

	deflated, err := base64.StdEncoding.DecodeString(locationQuery.Get("SAMLRequest"))
	require.NoError(ts.T(), err)
	requestXML, err := io.ReadAll(flate.NewReader(bytes.NewReader(deflated)))
	require.NoError(ts.T(), err)

	var authnRequest struct {
		ID string `xml:"ID,attr"`
	}
	require.NoError(ts.T(), xml.Unmarshal(requestXML, &authnRequest))
	require.NotEmpty(ts.T(), authnRequest.ID)
	require.NotEmpty(ts.T(), locationQuery.Get("RelayState"))

	return authnRequest.ID, locationQuery.Get("RelayState")
}

// postSAMLResponse sends a response to the Assertion Consumer Service the way
// the browser does after the identity provider authenticated the user.
func (ts *SSOTestSuite) postSAMLResponse(samlResponse, relayState string) *httptest.ResponseRecorder {
	form := url.Values{}
	form.Set("SAMLResponse", samlResponse)
	if relayState != "" {
		form.Set("RelayState", relayState)
	}

	req := httptest.NewRequest(http.MethodPost, "http://localhost/sso/saml/acs", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()

	ts.API.handler.ServeHTTP(w, req)

	return w
}

// requireSAMLSignIn checks that the Assertion Consumer Service signed the user
// in: it redirects to the site with a session and the SSO user exists.
func (ts *SSOTestSuite) requireSAMLSignIn(w *httptest.ResponseRecorder, email string) {
	require.Equal(ts.T(), http.StatusFound, w.Code, w.Header().Get("Location"))

	locationURL, err := url.Parse(w.Header().Get("Location"))
	require.NoError(ts.T(), err)
	require.Empty(ts.T(), locationURL.Query().Get("error_code"))

	fragment, err := url.ParseQuery(locationURL.Fragment)
	require.NoError(ts.T(), err)
	require.NotEmpty(ts.T(), fragment.Get("access_token"))
	require.NotEmpty(ts.T(), fragment.Get("refresh_token"))

	users := []models.User{}
	require.NoError(ts.T(), ts.API.db.Q().All(&users))
	require.Len(ts.T(), users, 1)
	require.Equal(ts.T(), email, users[0].GetEmail())
	require.True(ts.T(), users[0].IsSSOUser)
}

// requireSAMLRejection checks that the Assertion Consumer Service redirected
// to the site with the error code and did not issue a session.
func (ts *SSOTestSuite) requireSAMLRejection(w *httptest.ResponseRecorder, errorCode apierrors.ErrorCode) {
	require.Equal(ts.T(), http.StatusSeeOther, w.Code, w.Header().Get("Location"))

	locationURL, err := url.Parse(w.Header().Get("Location"))
	require.NoError(ts.T(), err)
	require.Equal(ts.T(), errorCode, locationURL.Query().Get("error_code"))
	require.NotContains(ts.T(), w.Header().Get("Location"), "access_token")
}

func (ts *SSOTestSuite) TestSamlAcsSPInitiated() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	requestID, relayState := ts.startSAMLFlow(sp.ProviderID)

	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    requestID,
		Email:           "sp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})

	ts.requireSAMLSignIn(ts.postSAMLResponse(samlResponse, relayState), "sp-initiated@example.com")

	// The RelayState is consumed by the first response, so replaying the
	// response does not sign in a second time.
	ts.requireSAMLRejection(ts.postSAMLResponse(samlResponse, relayState), apierrors.ErrorCodeSAMLRelayStateNotFound)

	sessions := []models.Session{}
	require.NoError(ts.T(), ts.API.db.Q().All(&sessions))
	require.Len(ts.T(), sessions, 1)
}

func (ts *SSOTestSuite) TestSamlAcsSPInitiatedWrongRequestID() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	_, relayState := ts.startSAMLFlow(sp.ProviderID)

	// a response to a request other than the one the RelayState belongs to
	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    "id-of-another-request",
		Email:           "sp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})

	ts.requireSAMLRejection(ts.postSAMLResponse(samlResponse, relayState), apierrors.ErrorCodeValidationFailed)

	users := []models.User{}
	require.NoError(ts.T(), ts.API.db.Q().All(&users))
	require.Empty(ts.T(), users)
}

// An assertion signed with a key other than the one in the metadata of the
// identity provider is rejected, whatever it says about its issuer.
func (ts *SSOTestSuite) TestSamlAcsUntrustedSignature() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	requestID, relayState := ts.startSAMLFlow(sp.ProviderID)

	// same entity ID, different key
	impostor := newSAMLTestIdentityProvider(ts.T())

	samlResponse := impostor.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    requestID,
		Email:           "impostor@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})

	ts.requireSAMLRejection(ts.postSAMLResponse(samlResponse, relayState), apierrors.ErrorCodeValidationFailed)

	users := []models.User{}
	require.NoError(ts.T(), ts.API.db.Q().All(&users))
	require.Empty(ts.T(), users)
}

// Identity providers that sign assertions with RSA-SHA1 are still accepted.
// Only the signature GoTrue puts on its own AuthnRequests is RSA-SHA256.
func (ts *SSOTestSuite) TestSamlAcsSHA1SignedAssertion() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	requestID, relayState := ts.startSAMLFlow(sp.ProviderID)

	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    requestID,
		Email:           "sha1@example.com",
		SignatureMethod: dsig.RSASHA1SignatureMethod,
	})

	ts.requireSAMLSignIn(ts.postSAMLResponse(samlResponse, relayState), "sha1@example.com")
}

func (ts *SSOTestSuite) TestSamlAcsIdPInitiated() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	// no AuthnRequest was sent: the response answers no request and comes
	// without a RelayState
	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		Email:           "idp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})

	ts.requireSAMLSignIn(ts.postSAMLResponse(samlResponse, ""), "idp-initiated@example.com")
}

// An unsolicited response that nevertheless names a request in InResponseTo
// is rejected. crewjam/saml v0.4.14 accepted it and v0.6.3 does not: a response
// that claims to answer a request has to answer one GoTrue sent. This test
// pins the stricter upstream rule deliberately, so that accepting such
// responses again is a decision and not the side effect of an upgrade.
func (ts *SSOTestSuite) TestSamlAcsIdPInitiatedWithInResponseTo() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    "id-set-by-the-identity-provider",
		Email:           "idp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})

	ts.requireSAMLRejection(ts.postSAMLResponse(samlResponse, ""), apierrors.ErrorCodeValidationFailed)

	users := []models.User{}
	require.NoError(ts.T(), ts.API.db.Q().All(&users))
	require.Empty(ts.T(), users)
}

// GOTRUE_SAML_ALLOW_IDP_INITIATED_IN_RESPONSE_TO accepts the unsolicited
// response above, as crewjam/saml v0.4.14 did. A response to a sign-in started
// here must still answer the request of that sign-in.
func (ts *SSOTestSuite) TestSamlAcsIdPInitiatedWithInResponseToAllowed() {
	ts.Config.SAML.AllowIDPInitiatedInResponseTo = true
	defer func() { ts.Config.SAML.AllowIDPInitiatedInResponseTo = false }()

	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	_, relayState := ts.startSAMLFlow(sp.ProviderID)
	wrongRequest := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    "id-of-another-request",
		Email:           "sp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})
	ts.requireSAMLRejection(ts.postSAMLResponse(wrongRequest, relayState), apierrors.ErrorCodeValidationFailed)

	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    "id-set-by-the-identity-provider",
		Email:           "idp-initiated@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})
	ts.requireSAMLSignIn(ts.postSAMLResponse(samlResponse, ""), "idp-initiated@example.com")
}

// crewjam/saml v0.4.14 saved a provider from metadata that lists several
// identity providers by taking the first one; v0.6.3 refuses such metadata.
// Providers stored that way keep working, and new ones are still refused.
func (ts *SSOTestSuite) TestSamlAcsStoredMetadataWithSeveralIdentityProviders() {
	idp := newSAMLTestIdentityProvider(ts.T())
	sp := ts.setupSAMLIdentityProvider(idp)

	other := newSAMLTestIdentityProvider(ts.T())
	other.EntityID = "https://other-idp.example.com/saml/metadata"

	// the provider's own entity is not the first one, so it has to be found
	// by its entity ID
	aggregate := `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` +
		other.MetadataXML() + idp.MetadataXML() + `</md:EntitiesDescriptor>`
	require.NoError(ts.T(), ts.API.db.RawQuery(
		"update saml_providers set metadata_xml = ? where sso_provider_id = ?",
		aggregate, sp.ProviderID,
	).Exec())

	requestID, relayState := ts.startSAMLFlow(sp.ProviderID)
	samlResponse := idp.Response(ts.T(), samlTestResponse{
		Destination:     sp.AcsURL,
		Audience:        sp.EntityID,
		InResponseTo:    requestID,
		Email:           "aggregate@example.com",
		SignatureMethod: dsig.RSASHA256SignatureMethod,
	})
	ts.requireSAMLSignIn(ts.postSAMLResponse(samlResponse, relayState), "aggregate@example.com")

	// Saving such metadata is still refused: which identity provider it
	// means would be a guess.
	third := newSAMLTestIdentityProvider(ts.T())
	third.EntityID = "https://third-idp.example.com/saml/metadata"
	body, err := json.Marshal(map[string]interface{}{
		"type": "saml",
		"metadata_xml": `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` +
			other.MetadataXML() + third.MetadataXML() + `</md:EntitiesDescriptor>`,
	})
	require.NoError(ts.T(), err)
	req := httptest.NewRequest(http.MethodPost, "http://localhost/admin/sso/providers", bytes.NewBuffer(body))
	req.Header.Set("Authorization", "Bearer "+ts.AdminJWT)
	w := httptest.NewRecorder()
	ts.API.handler.ServeHTTP(w, req)
	require.NotEqual(ts.T(), http.StatusCreated, w.Code, w.Body.String())

	providers := []models.SAMLProvider{}
	require.NoError(ts.T(), ts.API.db.Q().All(&providers))
	require.Len(ts.T(), providers, 1)
}
