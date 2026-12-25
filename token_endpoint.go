// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// The token endpoint of the Authority Plane the Platform Plane names, `/authority/v1/token`, where
// a credential exchanges what proves it for a token toward the one data plane the caller names
// (`req1-iam-community.md` Exchange a credential for a token, Present the JWT at `/token`).
//
// | Exchange            | Client authentication                                       | On the connection | Token                                     |
// | ------------------- | ----------------------------------------------------------- | ----------------- | ----------------------------------------- |
// | ExchangeCertificate | `tls_client_auth` (RFC 8705), `client_id` when it names one | The certificate   | `cnf.x5t#S256`, or `cnf.jkt` with a proof |
// | ExchangeAssertion   | `private_key_jwt` (RFC 7523), the JWT `client_assertion`    | No certificate    | `cnf.jkt`, always with a proof            |
//
// Every answer is checked to be what was asked: an access token of the type asked, bound as asked,
// toward the resource asked, from the issuer the Platform Plane publishes. Nothing here sends or
// prints a token or a JWT anywhere else.

const (
	tokenPath = "/authority/v1/token"
	// assertionType is RFC 7523's client assertion of a JWT.
	assertionType = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
)

// tokenURL is the Authority Plane's token endpoint at `address`: the URL a token request's DPoP
// proof names.
func tokenURL(address string) string { return strings.TrimRight(address, "/") + tokenPath }

// maxTokenLifetime bounds the `expires_in` a token answer may give, in seconds: a day, far above
// any token's life (an hour at most for a person, ten minutes for a workload).
const maxTokenLifetime = 24 * 60 * 60

// TokenEndpoint is the Authority Plane's token endpoint for one TokenRequest: the SDK gives it, its
// address and issuer read at the Platform Plane (PERMGUARD_PLATFORM_ENDPOINT, WithPlatformEndpoint),
// with the certificate the request's connection shows and the key its proofs are signed with.
type TokenEndpoint struct {
	platform    *platformSource
	tls         tlsBase
	resource    string
	binding     Binding
	certificate *Certificate
	proofKey    *ProofKey
}

// ExchangeCertificate exchanges the certificate shown for a token: `tls_client_auth` over a
// connection showing it, its Permguard ID or SPIFFE ID the `client_id` when it names one, none when
// its Identity Source's rules map it; bound to the certificate, or, toward a listener without
// mutual TLS, to the proof key with a DPoP proof.
func (e *TokenEndpoint) ExchangeCertificate(ctx context.Context) (Token, error) {
	if e == nil || e.certificate == nil {
		return Token{}, usage("no certificate is shown: nothing to exchange at the token endpoint")
	}
	form := url.Values{}
	if e.certificate.clientID != "" {
		form.Set("client_id", e.certificate.clientID)
	}
	return e.exchange(ctx, form, e.certificate)
}

// ExchangeAssertion exchanges a JWT of an `oidc` Identity Source for a token: `client_credentials`
// with the JWT as an RFC 7523 client assertion, `private_key_jwt`, on a connection that shows no
// certificate, with a DPoP proof of the proof key the token is bound to. A JWT has no certificate
// to show, so its token reaches listeners without mutual TLS only.
func (e *TokenEndpoint) ExchangeAssertion(ctx context.Context, jwt string) (Token, error) {
	if e == nil {
		return Token{}, usage("no token endpoint is given")
	}
	if e.binding != BindingDPoP {
		return Token{}, &Refusal{
			Class: ClassValidation, Code: CodeTLSClientCertificateRequired,
			Message: "a JWT's token is bound by DPoP and reaches listeners without mutual TLS only",
		}
	}
	jwt = strings.TrimSpace(jwt)
	if !compactJWS(jwt) {
		return Token{}, usage("the JWT is not one compact JWS, header.payload.signature, of base64url")
	}
	form := url.Values{"client_assertion_type": {assertionType}, "client_assertion": {jwt}}
	return e.exchange(ctx, form, nil)
}

// exchange asks a token with the client authentication of `form`, on a connection showing `shown`,
// and checks what comes back.
func (e *TokenEndpoint) exchange(ctx context.Context, form url.Values, shown *Certificate) (Token, error) {
	if e.platform == nil {
		return Token{}, usage("a credential that exchanges at the token endpoint needs the Platform Plane, where " +
			"the Authority Plane is read: WithPlatformEndpoint or " + EnvPlatformEndpoint)
	}
	if e.binding == BindingDPoP && e.proofKey == nil {
		return Token{}, usage("a token bound by DPoP is asked with a proof: the credential gives no proof key")
	}
	authority, err := e.platform.authority(ctx)
	if err != nil {
		return Token{}, err
	}
	// A token is asked only toward a data plane of the Authority Plane's org and partition: no
	// credential is ever shown to another installation.
	if named, err := ParsePermguardID(e.resource); err != nil || named.Org() != authority.identifier.Org() ||
		named.Partition() != authority.identifier.Partition() {
		return Token{}, usage(fmt.Sprintf("the resource %s is not of the Platform Plane's partition, %s/%s: its "+
			"tokens would be asked of another installation", e.resource, authority.identifier.Org(),
			authority.identifier.Partition()))
	}
	endpoint, err := url.Parse(authority.url)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return Token{}, usage(fmt.Sprintf("the Authority Plane's address `%s` is no https address", authority.url))
	}
	form.Set("grant_type", "client_credentials")
	form.Set("resource", e.resource)
	body := []byte(form.Encode())
	request, err := newRequest(http.MethodPost, tokenURL(authority.url), "application/x-www-form-urlencoded", nil)
	if err != nil {
		return Token{}, usage(err.Error())
	}
	conn, err := dialWire(ctx, endpoint, e.tls, shown)
	if err != nil {
		return Token{}, clientFailure(ctx, authorityPlaneNamed, err)
	}
	defer conn.close()
	var response *http.Response
	var payload []byte
	for attempt := 0; ; attempt++ {
		request.Body, request.ContentLength = nopBody(body), int64(len(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if e.binding == BindingDPoP {
			proof, err := e.proofKey.proof(http.MethodPost, request.URL.String(), "", conn.nonce, time.Now())
			if err != nil {
				return Token{}, usage(err.Error())
			}
			request.Header.Set("DPoP", proof)
		}
		response, payload, err = conn.roundTrip(ctx, request)
		if err != nil {
			return Token{}, clientFailure(ctx, authorityPlaneNamed, err)
		}
		if _, again := asksNonce(response, payload); again && e.binding == BindingDPoP && attempt == 0 && !conn.broken {
			continue
		}
		break
	}
	if response.StatusCode != http.StatusOK {
		return Token{}, tokenRefusal(response.StatusCode, payload, e.resource)
	}
	var answer tokenAnswer
	if err := json.Unmarshal(payload, &answer); err != nil || answer.AccessToken == "" || answer.ExpiresIn <= 0 ||
		answer.ExpiresIn > maxTokenLifetime {
		return Token{}, &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: "the Authority Plane answered something that is not a token answer",
		}
	}
	token, err := e.check(answer, shown, authority.issuer)
	if err != nil {
		return Token{}, err
	}
	token.ExpiresAt = time.Now().Add(time.Duration(answer.ExpiresIn) * time.Second)
	if shown != nil && shown.notAfter.Before(token.ExpiresAt) {
		token.ExpiresAt = shown.notAfter
	}
	return token, nil
}

// tokenAnswer is the token endpoint's answer (RFC 6749, section 5.1).
type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// check refuses a token that is not the one asked, and gives it as a Token otherwise, without its
// end: an access token of the type asked, bound as asked, toward the resource, from `issuer`.
func (e *TokenEndpoint) check(answer tokenAnswer, shown *Certificate, issuer string) (Token, error) {
	refused := func(why string) error {
		return &Refusal{Class: ClassAuthorization, Code: CodeUnauthenticated, Message: why}
	}
	if !printableWord(answer.AccessToken) {
		return Token{}, refused("the token is not one printable word")
	}
	header, claims, ok := jwtParts(answer.AccessToken)
	if !ok || !accessTokenType(header) {
		return Token{}, refused("the token endpoint issued something other than an access token")
	}
	token := Token{Value: answer.AccessToken, Type: TokenTypeBearer}
	if e.binding == BindingDPoP {
		token.Type, token.Bound = TokenTypeDPoP, e.proofKey.jkt
	} else if shown != nil {
		token.Bound = shown.x5t
	}
	if !strings.EqualFold(answer.TokenType, string(token.Type)) {
		return Token{}, refused(fmt.Sprintf("the token endpoint issued a %s token where a %s one was asked", answer.TokenType, token.Type))
	}
	if bound, _ := confirmationOf(claims); token.Bound == "" || bound != token.Bound {
		return Token{}, refused("the token endpoint bound the token to another confirmation than the one asked")
	}
	if claims["iss"] != issuer {
		return Token{}, refused("the token was issued by another issuer than " + issuer)
	}
	if claims["aud"] != e.resource {
		return Token{}, refused("the token is not for " + e.resource)
	}
	return token, nil
}

// confirmationOf is the one confirmation a token's `cnf` holds and its type: the `jkt` of a key or
// the `x5t#S256` of a certificate; nothing for a token without exactly one of them.
func confirmationOf(claims map[string]any) (string, TokenType) {
	confirmation, _ := claims["cnf"].(map[string]any)
	if len(confirmation) != 1 {
		return "", ""
	}
	if jkt, ok := confirmation["jkt"].(string); ok && jkt != "" {
		return jkt, TokenTypeDPoP
	}
	if x5t, ok := confirmation["x5t#S256"].(string); ok && x5t != "" {
		return x5t, TokenTypeBearer
	}
	return "", ""
}

// accessTokenType says whether a JWT's header names an access token, `typ` `at+jwt`.
func accessTokenType(header map[string]any) bool {
	typ, _ := header["typ"].(string)
	return strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), "at+jwt")
}

// base64URLAlphabet is the characters of base64url (RFC 4648, section 5).
const base64URLAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

// compactJWS says whether a text is one compact JWS, three parts of base64url, the first two not
// empty: the form a JWT of an issuer has, as the Permguard CLI checks it.
func compactJWS(text string) bool {
	parts := strings.Split(text, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" {
		return false
	}
	for index := 0; index < len(text); index++ {
		if !strings.ContainsRune(base64URLAlphabet+".", rune(text[index])) {
			return false
		}
	}
	return true
}

// jwtParts reads a compact JWS's header and claims, never its signature: the client checks what
// it was given, the Plane verifies it.
func jwtParts(token string) (map[string]any, map[string]any, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, nil, false
	}
	var header, claims map[string]any
	for index, target := range []*map[string]any{&header, &claims} {
		decoded, err := base64.RawURLEncoding.DecodeString(parts[index])
		if err != nil || json.Unmarshal(decoded, target) != nil {
			return nil, nil, false
		}
	}
	return header, claims, true
}

// tokenRefusal is RFC 6749's refusal as a Refusal: the error and its description, never anything
// sent.
func tokenRefusal(status int, payload []byte, resource string) error {
	var answer struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		Code        string `json:"code"`
		Message     string `json:"message"`
	}
	_ = json.Unmarshal(payload, &answer)
	code := answer.Error
	if code == "" {
		code = answer.Code
	}
	if code == "" {
		code = CodeHTTPStatus
	}
	message := answer.Description
	if message == "" {
		message = answer.Message
	}
	if message == "" {
		message = http.StatusText(status)
	}
	class := ClassUnavailable
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		class = ClassAuthorization
	case http.StatusBadRequest:
		class = ClassValidation
	}
	return &Refusal{
		Class:      class,
		Code:       printable(code, 64),
		Message:    fmt.Sprintf("no token toward %s: %s", resource, printable(message, 256)),
		HTTPStatus: status,
	}
}

// printable is at most `limit` characters of `text`, without a control character.
func printable(text string, limit int) string {
	var kept []rune
	for _, character := range text {
		if len(kept) == limit {
			break
		}
		if character >= 0x20 && character != 0x7f {
			kept = append(kept, character)
		}
	}
	return string(kept)
}
