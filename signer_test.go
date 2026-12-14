package signer

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func fixedTime() time.Time {
	return time.Date(2018, 10, 1, 0, 0, 0, 0, time.UTC)
}

func expiredTime() time.Time {
	return fixedTime().Add(-time.Duration(3 * time.Hour))
}

func TestSigner(t *testing.T) {
	signer, _ := NewWithPrefixAndNowFunc("foo", "bar", "", fixedTime)
	req, _ := http.NewRequest("GET", "https://example.com/path", nil)

	err := signer.SignRequest(req)
	if !assert.Nil(t, err) {
		return
	}

	signedDate := req.Header.Get(HeaderSignedDate)
	signature := req.Header.Get(HeaderAuthorization)

	nowFormatted := fixedTime().UTC().Format(TimeFormat)
	assert.Equal(t, signedDate, nowFormatted)
	assert.Equal(t, "HmacSHA256;Credential:foo;SignedHeaders:SignedDate;Signature:mws6Zf5yd8e2dhiCR0fMVyaisvLliNNqnCWpyy1am08=", signature)
}

func TestSignerWithHeaders(t *testing.T) {
	signer, _ := NewWithPrefixAndNowFunc("foo", "bar", "", fixedTime, SignHeaders("X-Extra-Header"))
	req, _ := http.NewRequest("GET", "https://example.com/path", nil)

	req.Header.Add("X-Extra-Header", "RonSwanson")

	err := signer.SignRequest(req)
	if !assert.Nil(t, err) {
		return
	}

	signedDate := req.Header.Get(HeaderSignedDate)
	signature := req.Header.Get(HeaderAuthorization)

	nowFormatted := fixedTime().UTC().Format(TimeFormat)
	assert.Equal(t, signedDate, nowFormatted)
	assert.Equal(t, "HmacSHA256;Credential:foo;SignedHeaders:SignedDate,X-Extra-Header;Signature:PzvhPpR98P2rcfWY3Cg8FzcPJdnqkOuy8xMQ+YeBViM=", signature)
}

func TestMissingKeys(t *testing.T) {
	signer, err := NewWithPrefixAndNowFunc("foo", "", "", fixedTime)
	assert.Nil(t, signer)
	assert.Equal(t, ErrMissingShareSecret, err)
	signer, err = NewWithPrefixAndNowFunc("", "bar", "", fixedTime)
	assert.Nil(t, signer)
	assert.Equal(t, ErrMissingSharedKey, err)
}

func TestValidator(t *testing.T) {
	signer, _ := NewWithPrefixAndNowFunc("foo", "bar", "", fixedTime)
	req, _ := http.NewRequest("GET", "https://example.com/path", nil)

	signer.SignRequest(req)

	valid, err := signer.ValidateRequest(req)
	assert.True(t, valid)
	assert.Nil(t, err)

	badSigner, _ := New("foo", "baz")
	badSigner.SignRequest(req)
	valid, err = signer.ValidateRequest(req)
	assert.False(t, valid)
	assert.Equal(t, ErrInvalidSignature, err)

	badCreds, _ := New("fooz", "bar")
	badCreds.SignRequest(req)
	valid, err = signer.ValidateRequest(req)
	assert.False(t, valid)
	assert.Equal(t, ErrInvalidCredential, err)

	expiredSigner, _ := NewWithPrefixAndNowFunc("foo", "bar", "", expiredTime)
	expiredSigner.SignRequest(req)
	valid, err = signer.ValidateRequest(req)
	assert.False(t, valid)
	assert.Equal(t, ErrSignatureExpired, err)

	err = signer.SignRequest(req)
	if !assert.Nil(t, err) {
		return
	}
	authSig := req.Header.Get(HeaderAuthorization)
	req.Header.Set(HeaderAuthorization, strings.Replace(authSig, AlgorithmName, "BogusAlg", 1))
	valid, err = signer.ValidateRequest(req)
	assert.Equal(t, ErrInvalidSignature, err)
	assert.False(t, valid)
}

func TestMultiHeaders(t *testing.T) {
	signer, _ := New("foo", "bar",
		WithNowFunc(fixedTime),
		SignMethod(),
		SignParam(),
		SignHeaders("Api-Version"))
	req, _ := http.NewRequest("GET", "https://example.com/some/path", nil)
	req.Header.Add("Api-Version", "1")

	err := signer.SignRequest(req)
	if !assert.Nil(t, err) {
		return
	}

	valid, err := signer.ValidateRequest(req)
	if !assert.Nil(t, err) {
		return
	}
	assert.True(t, valid)
	sig := req.Header.Get(HeaderAuthorization)
	parts := strings.Split(sig, ";")
	if !assert.Equal(t, 4, len(parts)) {
		return
	}
	assert.Equal(t, "SignedHeaders:SignedDate,Api-Version,param,method", parts[2])
}

func TestWithBody(t *testing.T) {
	signer, _ := New("foo", "bar",
		WithNowFunc(fixedTime),
		SignMethod(),
		SignParam(),
		SignBody())
	body := strings.NewReader("{}")
	req, _ := http.NewRequest("GET", "https://example.com/some/path", body)

	err := signer.SignRequest(req)
	if !assert.Nil(t, err) {
		return
	}

	valid, err := signer.ValidateRequest(req)
	assert.Nil(t, err)
	assert.True(t, valid)
}

func TestGetSharedKey(t *testing.T) {
	signer, _ := New("someSharedKey", "bar",
		WithNowFunc(fixedTime),
		SignMethod(),
		SignParam(),
		SignBody())
	body := strings.NewReader("{}")
	req, _ := http.NewRequest("GET", "https://example.com/some/path", body)
	signer.SignRequest(req)

	sharedKey, err := GetSharedKey(req)
	assert.Nil(t, err)
	assert.Equal(t, "someSharedKey", sharedKey)
}

func TestWithExtraHeader(t *testing.T) {
	extraHeader := "X-Extra-Header"
	extraValue := "RonSwanson"

	signer, _ := New("someSharedKey", "bar",
		WithNowFunc(fixedTime))

	body := strings.NewReader("{}")
	req, _ := http.NewRequest("GET", "https://example.com/some/path", body)
	req.Header.Set(extraHeader, extraValue)

	err := signer.SignRequest(req, extraHeader)
	if !assert.Nil(t, err) {
		return
	}

	valid, err := signer.ValidateRequest(req, extraHeader)
	assert.Nil(t, err)
	assert.True(t, valid)

	testReq, _ := http.NewRequest(req.Method, "https://foo", nil)
	testReq.Header.Set(HeaderAuthorization, req.Header.Get(HeaderAuthorization))
	testReq.Header.Set(HeaderSignedDate, req.Header.Get(HeaderSignedDate))
	testReq.Header.Set(extraHeader, extraValue)

	valid, err = signer.ValidateRequest(testReq, extraHeader)
	assert.Nil(t, err)
	assert.True(t, valid)
}

// TestSignedHeadersSwapAttack verifies the fix for the SignedHeaders-swap
// vulnerability: an attacker who captures a signed request must not be
// able to replay its signature against a different request by renaming
// which header the SignedHeaders list claims carries the signed content.
// See docs/nih-signer-signedheaders-swap.
func TestSignedHeadersSwapAttack(t *testing.T) {
	key, secret := "victim-shared-key", "victim-shared-secret"
	server, _ := NewWithPrefixAndNowFunc(key, secret, "", fixedTime, SignBody())
	client, _ := NewWithPrefixAndNowFunc(key, secret, "", fixedTime, SignBody())

	legitBody := `{"action":"read","amount":1}`
	legit, _ := http.NewRequest("POST", "https://api.example/v1/thing", strings.NewReader(legitBody))
	err := client.SignRequest(legit)
	if !assert.Nil(t, err) {
		return
	}

	valid, err := server.ValidateRequest(legit)
	assert.Nil(t, err)
	assert.True(t, valid, "legitimately signed request must still validate")

	authHeader := legit.Header.Get(HeaderAuthorization)
	comps := strings.Split(authHeader, ";")
	receivedSignature := strings.TrimPrefix(comps[3], "Signature:")

	// Attacker: different method, different (forged) body. The original
	// signed body is smuggled into an arbitrary header ("X-Carry") and
	// SignedHeaders is rewritten to name that header instead of "body",
	// while reusing the captured signature.
	forgedBody := `{"action":"delete","amount":999999}`
	attack, _ := http.NewRequest("DELETE", "https://api.example/v1/thing", strings.NewReader(forgedBody))
	attack.Header.Set(HeaderSignedDate, legit.Header.Get(HeaderSignedDate))
	attack.Header.Set("X-Carry", legitBody)
	attack.Header.Set(HeaderAuthorization, "HmacSHA256;Credential:"+key+";SignedHeaders:SignedDate,X-Carry;Signature:"+receivedSignature)

	valid, err = server.ValidateRequest(attack)
	assert.False(t, valid, "forged request with swapped SignedHeaders must not validate")
	assert.Equal(t, ErrInvalidSignature, err)
}
