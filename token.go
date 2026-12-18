// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Access tokens, obtained at the Authority Plane's token endpoint with the client's credential,
// for the one destination the caller names, held while they serve and obtained again when a third
// of their lifetime is left, always by presenting the credential again.
//
// | Credential  | Listener | Token                                                  | Sent as                          |
// | ----------- | -------- | ------------------------------------------------------ | -------------------------------- |
// | Access key  | TLS      | A bearer, no `cnf`                                     | `Authorization: Bearer`          |
// | Access key  | mTLS     | None: its holder has no certificate to show            | Refused                          |
// | Attestation | TLS      | `token_type` `DPoP`, `cnf.jkt`, a proof at `/token`    | `Authorization: DPoP` and `DPoP` |
// | Attestation | mTLS     | `cnf.x5t#S256`, the certificate at `/token`            | `Authorization: Bearer`, the same certificate |
//
// An access key's token is a bearer unless the Authority Plane requires a bound one, as under
// `regulated`, where a bearer ask is refused `invalid_dpop_proof`: the client then generates an EC
// P-256 key of its own, kept in memory for its life, and binds every later token to it. Tokens are
// held by issuer, subject, `resource`, profile and confirmation, so a token is never sent toward
// another destination, on a listener of another profile, or beside a certificate it does not name.

const tokenPath = "/authority/v1/token"

// tokenURL is the Authority Plane's token endpoint at `address`: the URL a token request's DPoP
// proof names.
func tokenURL(address string) string { return strings.TrimRight(address, "/") + tokenPath }

// maxTokenLifetime bounds the `expires_in` a token answer may give, in seconds: a day, far above
// any token's life (an hour at most for a person, ten minutes for a workload).
const maxTokenLifetime = 24 * 60 * 60

// profile is a token's profile: exactly one, never combined.
type profile int

const (
	// profileBearer is an access key's token, without `cnf`, on TLS.
	profileBearer profile = iota
	// profileDPoP is bound to a key by `cnf.jkt`, sent with a DPoP proof, on TLS.
	profileDPoP
	// profileCertificate is bound to a certificate by `cnf.x5t#S256`, sent beside it, on mTLS.
	profileCertificate
)

// issued is a token, its profile, and when it stops serving.
type issued struct {
	token     string
	profile   profile
	expiresAt time.Time
	// ahead is how long before expiresAt it is obtained again: a third of its lifetime.
	ahead time.Duration
}

func (i issued) serves(now time.Time) bool { return now.Add(i.ahead).Before(i.expiresAt) }

func (i issued) valid(now time.Time) bool { return now.Before(i.expiresAt) }

// heldKey is what a held token is kept under.
type heldKey struct {
	issuer       string
	subject      string
	resource     string
	profile      profile
	confirmation string
}

// tokenSource is a client's tokens from the Authority Plane its Platform Plane names.
type tokenSource struct {
	credentials *Credentials
	platform    *platformSource
	tls         tlsBase

	mu   sync.Mutex
	held map[heldKey]issued
	// bound is the key an access key's tokens are bound to once the Authority Plane required one.
	bound *proofKey
	// obtaining serializes the asks, so concurrent calls wait for one token rather than ask many;
	// a call waits for it only until its own context ends.
	obtaining chan struct{}
}

func newTokenSource(credentials *Credentials, platform *platformSource, tls tlsBase) *tokenSource {
	return &tokenSource{
		credentials: credentials, platform: platform, tls: tls.byDNSName(),
		held: map[heldKey]issued{}, obtaining: make(chan struct{}, 1),
	}
}

// profileFor is the profile a token toward `on` takes with this source's credential.
func (s *tokenSource) profileFor(on listener, address string) (profile, error) {
	attested := s.credentials.attestation != nil
	switch {
	case on == listenerMTLS && attested:
		return profileCertificate, nil
	case on == listenerMTLS:
		return 0, &Refusal{
			Class: ClassValidation,
			Code:  CodeTLSClientCertificateRequired,
			Message: address + " asks for a client certificate, and this client signs in with an access key. " +
				"Use a certificate (PERMGUARD_TLS_CERT_FILE, PERMGUARD_TLS_KEY_FILE) or a listener without mutual TLS.",
		}
	case attested:
		return profileDPoP, nil
	default:
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.bound != nil {
			return profileDPoP, nil
		}
		return profileBearer, nil
	}
}

// proofKeyFor is the key a DPoP token is proved with: the attestation's, or the one an access key
// bound.
func (s *tokenSource) proofKeyFor(shown *attestation) *proofKey {
	if shown != nil {
		return shown.proof
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bound
}

// token is the token toward `resource` for a connection to `on` showing `shown`: the one held
// while it serves, otherwise a new one. Once the attestation has expired no new token is asked;
// the one held serves until it ends, and so does it while the Authority Plane cannot give another.
func (s *tokenSource) token(ctx context.Context, resource string, on listener, address string, shown *attestation) (issued, error) {
	asked, err := s.profileFor(on, address)
	if err != nil {
		return issued{}, err
	}
	if s.credentials.attestation != nil && shown == nil {
		return issued{}, usage("no attestation was shown on the connection: nothing to ask a token with")
	}
	if held, ok := s.serving(resource, asked, shown); ok {
		return held, nil
	}
	select {
	case s.obtaining <- struct{}{}:
		defer func() { <-s.obtaining }()
	case <-ctx.Done():
		return issued{}, clientFailure(ctx, authorityPlaneNamed, ctx.Err())
	}
	if held, ok := s.serving(resource, asked, shown); ok {
		return held, nil
	}
	var obtained issued
	if shown != nil && !time.Now().Before(shown.notAfter) {
		err = usage(fmt.Sprintf("the attestation of %s expired at %s: no new token is asked with it; renew the certificate",
			shown.identifier, shown.notAfter.UTC().Format(time.RFC3339)))
	} else {
		obtained, err = s.obtain(ctx, resource, asked, shown)
	}
	// The Authority Plane binds every token, as under `regulated`: a bearer ask is refused for the
	// proof it lacked, and the access key binds a key of its own and asks once more.
	if refusal, ok := err.(*Refusal); ok && asked == profileBearer && refusal.Code == CodeInvalidDPoPProof {
		if err = s.bind(); err == nil {
			asked = profileDPoP
			obtained, err = s.obtain(ctx, resource, asked, shown)
		}
	}
	key := s.keyOf(resource, asked, shown)
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		// While the Authority Plane cannot be reached, the token held serves until it ends; a
		// credential it refused is refused now.
		var refusal *Refusal
		if held, ok := s.held[key]; ok && held.valid(now) && errors.As(err, &refusal) && refusal.Class == ClassUnavailable {
			return held, nil
		}
		delete(s.held, key)
		return issued{}, err
	}
	for kept, held := range s.held {
		if !held.valid(now) {
			delete(s.held, kept)
		}
	}
	s.held[key] = obtained
	return obtained, nil
}

// serving is the token held for this ask while it serves.
func (s *tokenSource) serving(resource string, asked profile, shown *attestation) (issued, bool) {
	key := s.keyOf(resource, asked, shown)
	s.mu.Lock()
	defer s.mu.Unlock()
	held, ok := s.held[key]
	return held, ok && held.serves(time.Now())
}

// forget drops every token held: a listener refused one, and the next request obtains another.
func (s *tokenSource) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.held = map[heldKey]issued{}
}

func (s *tokenSource) bind() error {
	key, err := generatedProofKey()
	if err != nil {
		return usage(err.Error())
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bound == nil {
		s.bound = key
	}
	return nil
}

func (s *tokenSource) keyOf(resource string, asked profile, shown *attestation) heldKey {
	key := heldKey{resource: resource, profile: asked, issuer: s.platform.heldIssuer()}
	switch {
	case shown != nil && asked == profileDPoP:
		key.subject, key.confirmation = shown.identifier, shown.proof.jkt
	case shown != nil:
		key.subject, key.confirmation = shown.identifier, shown.x5t
	default:
		key.subject = s.credentials.keyFile
		if asked == profileDPoP {
			if bound := s.proofKeyFor(nil); bound != nil {
				key.confirmation = bound.jkt
			}
		}
	}
	return key
}

// tokenAnswer is the token endpoint's answer (RFC 6749, section 5.1).
type tokenAnswer struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
}

// obtain asks a new token, checked to be what was asked: an access token of the profile asked,
// bound as asked, toward the destination asked, from the issuer the Platform Plane publishes.
func (s *tokenSource) obtain(ctx context.Context, resource string, asked profile, shown *attestation) (issued, error) {
	authority, err := s.platform.authority(ctx)
	if err != nil {
		return issued{}, err
	}
	// A token is asked only toward a data plane of the partition the Platform Plane serves.
	if named, err := ParseIdentifier(resource); err != nil || named.Org() != authority.identifier.Org() ||
		named.Partition() != authority.identifier.Partition() {
		return issued{}, usage(fmt.Sprintf("the resource %s is not of the partition of the Platform Plane at %s, %s/%s",
			resource, s.platform.endpoint, authority.identifier.Org(), authority.identifier.Partition()))
	}
	endpoint, err := url.Parse(authority.url)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return issued{}, usage(fmt.Sprintf("the Authority Plane's address `%s` is no https address", authority.url))
	}
	form := url.Values{"grant_type": {"client_credentials"}, "resource": {resource}}
	request, err := newRequest(http.MethodPost, tokenURL(authority.url),
		"application/x-www-form-urlencoded", nil)
	if err != nil {
		return issued{}, usage(err.Error())
	}
	if shown != nil {
		form.Set("client_id", shown.identifier)
	} else {
		accessKey, secretKey, err := readKeyFile(s.credentials.keyFile)
		if err != nil {
			return issued{}, err
		}
		pair := url.QueryEscape(accessKey) + ":" + url.QueryEscape(string(secretKey))
		request.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(pair)))
	}
	body := []byte(form.Encode())
	conn, err := dialWire(ctx, endpoint, s.tls, shown)
	if err != nil {
		return issued{}, clientFailure(ctx, authorityPlaneNamed, err)
	}
	defer conn.close()
	var response *http.Response
	var payload []byte
	for attempt := 0; ; attempt++ {
		request.Body, request.ContentLength = nopBody(body), int64(len(body))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if asked == profileDPoP {
			proof, err := s.proofKeyFor(shown).proof(http.MethodPost, request.URL.String(), "", conn.nonce, time.Now())
			if err != nil {
				return issued{}, usage(err.Error())
			}
			request.Header.Set("DPoP", proof)
		}
		response, payload, err = conn.roundTrip(ctx, request)
		if err != nil {
			return issued{}, clientFailure(ctx, authorityPlaneNamed, err)
		}
		if _, again := asksNonce(response, payload); again && asked == profileDPoP && attempt == 0 && !conn.broken {
			continue
		}
		break
	}
	if response.StatusCode != http.StatusOK {
		return issued{}, tokenRefusal(response.StatusCode, payload, resource)
	}
	var answer tokenAnswer
	if err := json.Unmarshal(payload, &answer); err != nil || answer.AccessToken == "" || answer.ExpiresIn <= 0 ||
		answer.ExpiresIn > maxTokenLifetime {
		return issued{}, &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: "the Authority Plane answered something that is not a token answer",
		}
	}
	if err := s.check(answer, asked, shown, resource, authority.issuer); err != nil {
		return issued{}, err
	}
	now := time.Now()
	lifetime := time.Duration(answer.ExpiresIn) * time.Second
	expiresAt := now.Add(lifetime)
	if shown != nil && shown.notAfter.Before(expiresAt) {
		expiresAt = shown.notAfter
	}
	return issued{token: answer.AccessToken, profile: asked, expiresAt: expiresAt, ahead: lifetime / 3}, nil
}

// check refuses a token that is not the one asked: nothing is held, and nothing is sent.
func (s *tokenSource) check(answer tokenAnswer, asked profile, shown *attestation, resource, issuer string) error {
	refused := func(why string) error {
		return &Refusal{Class: ClassAuthorization, Code: CodeUnauthenticated, Message: why}
	}
	if !printableWord(answer.AccessToken) {
		return refused("the token is not one printable word")
	}
	header, claims, ok := jwtParts(answer.AccessToken)
	typ, _ := header["typ"].(string)
	if !ok || !strings.EqualFold(strings.TrimPrefix(strings.ToLower(typ), "application/"), "at+jwt") {
		return refused("the token endpoint issued something other than an access token")
	}
	expectedType := "Bearer"
	if asked == profileDPoP {
		expectedType = "DPoP"
	}
	if !strings.EqualFold(answer.TokenType, expectedType) {
		return refused(fmt.Sprintf("the token endpoint issued a %s token where a %s one was asked", answer.TokenType, expectedType))
	}
	confirmation, _ := claims["cnf"].(map[string]any)
	var bound bool
	switch asked {
	case profileDPoP:
		key := s.proofKeyFor(shown)
		bound = len(confirmation) == 1 && key != nil && confirmation["jkt"] == key.jkt
	case profileCertificate:
		bound = len(confirmation) == 1 && confirmation["x5t#S256"] == shown.x5t
	default:
		_, present := claims["cnf"]
		bound = !present
	}
	if !bound {
		return refused("the token endpoint bound the token to another confirmation than the one asked")
	}
	if claims["iss"] != issuer {
		return refused("the token was issued by another issuer than " + issuer)
	}
	if claims["aud"] != resource {
		return refused("the token is not for " + resource)
	}
	return nil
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
