/*
Copyright © The ESO Authors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package secretsmanager

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

// fakeSM answers like the Secrets Manager API under a path prefix and records the requests.
type fakeSM struct {
	server *httptest.Server
	prefix string

	mu       sync.Mutex
	paths    []string
	tokens   []string
	secrets  map[string]string         // key -> plain value of the current version
	versions map[string]map[int]string // key -> version -> plain value
	status   int                       // non-zero: every request fails with it
	body     string                    // error body used with status
}

func newFakeSM(t *testing.T, prefix string) *fakeSM {
	t.Helper()
	sm := &fakeSM{prefix: prefix, secrets: map[string]string{}, versions: map[string]map[int]string{}}
	sm.server = httptest.NewServer(http.HandlerFunc(sm.handle))
	t.Cleanup(sm.server.Close)
	return sm
}

func (s *fakeSM) url() string { return s.server.URL + s.prefix }

func (s *fakeSM) requests() ([]string, []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.paths...), append([]string(nil), s.tokens...)
}

func (s *fakeSM) handle(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.paths = append(s.paths, r.URL.Path)
	s.tokens = append(s.tokens, r.Header.Get("X-Auth-Token"))
	status, body := s.status, s.body
	s.mu.Unlock()

	if status != 0 {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, s.prefix+"/v1/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	key := parts[0]
	var value string
	var version int
	switch {
	case len(parts) == 1:
		plain, found := s.secrets[key]
		if !found {
			s.notFound(w, key)
			return
		}
		value, version = plain, 3
	case len(parts) == 3 && parts[1] == "versions":
		_, _ = fmt.Sscanf(parts[2], "%d", &version)
		plain, found := s.versions[key][version]
		if !found {
			s.notFound(w, key)
			return
		}
		value = plain
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if len(parts) == 1 {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    key,
			"version": map[string]any{"value": b64(value), "version_id": version, "is_current": true},
		})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"value": b64(value), "version_id": version})
}

func (s *fakeSM) notFound(w http.ResponseWriter, key string) {
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"status_text": "NOT_FOUND", "error_text": "secret " + key + " not found"})
}

// newRealSDKClient builds the provider client on the real SDK against url.
func newRealSDKClient(t *testing.T, token, url string) *Client {
	t.Helper()
	api, err := newSDKClient(token, url, http.DefaultClient)
	require.NoError(t, err)
	return &Client{api: api}
}

func TestSDKClientDecodesBase64Values(t *testing.T) {
	sm := newFakeSM(t, "")
	sm.secrets["plain"] = "plain-value"
	sm.secrets["json"] = `{"user":"admin"}`
	sm.versions["plain"] = map[int]string{1: "old-value"}
	client := newRealSDKClient(t, "tok", sm.url())
	ctx := context.Background()

	got, err := client.GetSecret(ctx, remoteRef("plain", "", ""))
	require.NoError(t, err)
	assert.Equal(t, "plain-value", string(got))

	got, err = client.GetSecret(ctx, remoteRef("json", "latest", "user"))
	require.NoError(t, err)
	assert.Equal(t, "admin", string(got))

	got, err = client.GetSecret(ctx, remoteRef("plain", "1", ""))
	require.NoError(t, err)
	assert.Equal(t, "old-value", string(got))

	paths, tokens := sm.requests()
	assert.Equal(t, []string{"/v1/plain", "/v1/json", "/v1/plain/versions/1"}, paths)
	assert.Equal(t, []string{"tok", "tok", "tok"}, tokens)
}

func TestSDKClientNotFoundWithJSONBody(t *testing.T) {
	sm := newFakeSM(t, "")
	client := newRealSDKClient(t, "tok", sm.url())

	_, err := client.GetSecret(context.Background(), remoteRef("absent", "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)

	_, err = client.GetSecret(context.Background(), remoteRef("absent", "7", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)

	_, err = client.GetSecretMap(context.Background(), remoteRef("absent", "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)
}

func TestSDKClientAPIURLWithPath(t *testing.T) {
	for _, tt := range []struct {
		name   string
		suffix string
	}{
		{name: "no trailing slash"},
		{name: "trailing slash", suffix: "/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sm := newFakeSM(t, "/secrets-manager")
			sm.secrets["plain"] = "plain-value"
			sm.versions["plain"] = map[int]string{2: "second"}
			client := newRealSDKClient(t, "tok", sm.url()+tt.suffix)

			got, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))
			require.NoError(t, err)
			assert.Equal(t, "plain-value", string(got))
			got, err = client.GetSecret(context.Background(), remoteRef("plain", "2", ""))
			require.NoError(t, err)
			assert.Equal(t, "second", string(got))

			paths, _ := sm.requests()
			assert.Equal(t, []string{"/secrets-manager/v1/plain", "/secrets-manager/v1/plain/versions/2"}, paths)
		})
	}
}

func TestSDKClientBackendErrors(t *testing.T) {
	tests := []struct {
		name      string
		status    int
		body      string
		errText   string
		wantUnaut bool
	}{
		{name: "forbidden", status: http.StatusForbidden, body: `{"status_text":"FORBIDDEN","error_text":"no access"}`, errText: "FORBIDDEN"},
		{name: "server error", status: http.StatusInternalServerError, body: `{"status_text":"INTERNAL_SERVER_ERROR","error_text":"boom"}`, errText: "INTERNAL_SERVER_ERROR"},
		{name: "non-JSON error body", status: http.StatusBadGateway, body: `<html>bad gateway</html>`, errText: "failed to get secret"},
		{name: "unauthorized", status: http.StatusUnauthorized, errText: "AUTH_TOKEN_UNAUTHORIZED", wantUnaut: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sm := newFakeSM(t, "")
			sm.status, sm.body = tt.status, tt.body
			client := newRealSDKClient(t, "tok", sm.url())
			invalidated := 0
			client.onUnauthorized = func() { invalidated++ }

			for _, ref := range []esv1.ExternalSecretDataRemoteRef{remoteRef("any", "", ""), remoteRef("any", "1", "")} {
				_, err := client.GetSecret(context.Background(), ref)
				require.ErrorContains(t, err, tt.errText)
				assert.NotErrorIs(t, err, esv1.NoSecretErr)
			}
			if tt.wantUnaut {
				assert.Equal(t, 2, invalidated)
			} else {
				assert.Zero(t, invalidated, "only 401 drops the cached token")
			}

			result, err := client.Validate()
			require.Error(t, err)
			assert.Equal(t, esv1.ValidationResultError, result)
		})
	}
}

// fakeKeystone issues a numbered token on POST /v3/auth/tokens.
type fakeKeystone struct {
	server *httptest.Server
	calls  atomic.Int32
}

func newFakeKeystone(t *testing.T) *fakeKeystone {
	t.Helper()
	ks := &fakeKeystone{}
	ks.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v3/auth/tokens" {
			http.NotFound(w, r)
			return
		}
		n := ks.calls.Add(1)
		w.Header().Set("X-Subject-Token", fmt.Sprintf("token-%d", n))
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"issued_at":  time.Now().UTC().Format(time.RFC3339),
		}})
	}))
	t.Cleanup(ks.server.Close)
	return ks
}

func TestNewClientEndToEndWithFakeKeystoneAndSecretsManager(t *testing.T) {
	ks := newFakeKeystone(t)
	sm := newFakeSM(t, "/secrets-manager")
	sm.secrets["db"] = `{"user":"admin","password":"s3cret"}`
	provider := &Provider{tokens: common.Tokens(), newAPI: newSDKClient, newHTTPFn: common.NewHTTPClient}
	spec := validSpec()
	spec.AuthURL = ks.server.URL + "/v3"
	spec.APIURL = sm.url()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	ctx := context.Background()

	client, err := provider.NewClient(ctx, secretStore(spec), kube, testNamespace)
	require.NoError(t, err)

	got, err := client.GetSecret(ctx, remoteRef("db", "", "password"))
	require.NoError(t, err)
	assert.Equal(t, "s3cret", string(got))
	m, err := client.GetSecretMap(ctx, remoteRef("db", "", ""))
	require.NoError(t, err)
	assert.Equal(t, map[string][]byte{"user": []byte("admin"), "password": []byte("s3cret")}, m)
	_, err = client.GetSecret(ctx, remoteRef("absent", "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)

	_, tokens := sm.requests()
	for _, token := range tokens {
		assert.Equal(t, "token-1", token)
	}

	// A second client for the same store reuses the cached token.
	_, err = provider.NewClient(ctx, secretStore(spec), kube, testNamespace)
	require.NoError(t, err)
	assert.EqualValues(t, 1, ks.calls.Load())

	// A rejected token is dropped: the next client asks Keystone again.
	sm.mu.Lock()
	sm.status = http.StatusUnauthorized
	sm.mu.Unlock()
	// "db" was cached by this client, so an uncached key reaches the API.
	_, err = client.GetSecret(ctx, remoteRef("not-cached", "", ""))
	require.Error(t, err)
	sm.mu.Lock()
	sm.status = 0
	sm.mu.Unlock()
	client, err = provider.NewClient(ctx, secretStore(spec), kube, testNamespace)
	require.NoError(t, err)
	assert.EqualValues(t, 2, ks.calls.Load())
	got, err = client.GetSecret(ctx, remoteRef("db", "", "user"))
	require.NoError(t, err)
	assert.Equal(t, "admin", string(got))
	_, tokens = sm.requests()
	assert.Equal(t, "token-2", tokens[len(tokens)-1])
}
