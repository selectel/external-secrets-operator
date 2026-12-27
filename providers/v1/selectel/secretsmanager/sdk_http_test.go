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
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

// fakeCloud serves Keystone under /v3 and the Secrets Manager API under /secrets-manager, the
// address of which is given only by the service catalog of the token response.
type fakeCloud struct {
	server *httptest.Server

	mu       sync.Mutex
	issued   int      // token requests
	paths    []string // API requests
	tokens   []string // tokens of the API requests
	secrets  map[string]string
	versions map[string]map[int]string
	failures []int // statuses of the next API requests
	// brokenRead, when set, answers instead of the API to the reads of a secret, not to the listing.
	brokenRead   http.HandlerFunc
	keystoneGone bool // token requests are answered with 404
}

const (
	smPrefix = "/secrets-manager"
	password = "pa55"
)

// newFakeCloud returns a cloud that is not started yet.
func newFakeCloud(t *testing.T) *fakeCloud {
	t.Helper()
	c := &fakeCloud{secrets: map[string]string{}, versions: map[string]map[int]string{}}
	c.server = httptest.NewUnstartedServer(http.HandlerFunc(c.handle))
	t.Cleanup(c.server.Close)
	return c
}

func startFakeCloud(t *testing.T) *fakeCloud {
	t.Helper()
	c := newFakeCloud(t)
	c.server.Start()
	return c
}

func (c *fakeCloud) store() *esv1.SecretStore {
	spec := validSpec()
	spec.AuthURL = c.server.URL + "/v3"
	return secretStore(spec)
}

// client returns a provider client of the store, built on the real SDK.
func (c *fakeCloud) client(t *testing.T, provider esv1.Provider, store *esv1.SecretStore) esv1.SecretsClient {
	t.Helper()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	client, err := provider.NewClient(context.Background(), store, kube, testNamespace)
	require.NoError(t, err)
	return client
}

func (c *fakeCloud) seen() (int, []string, []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.issued, append([]string(nil), c.paths...), append([]string(nil), c.tokens...)
}

func (c *fakeCloud) fail(statuses ...int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failures = statuses
}

func (c *fakeCloud) handle(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if r.URL.Path == "/v3/auth/tokens" {
		c.issueToken(w, r)
		return
	}
	c.paths = append(c.paths, r.URL.Path)
	c.tokens = append(c.tokens, r.Header.Get("X-Auth-Token"))
	if len(c.failures) > 0 {
		w.WriteHeader(c.failures[0])
		c.failures = c.failures[1:]
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, smPrefix+"/v1/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if rest == "" {
		keys := []map[string]string{}
		for name := range c.secrets {
			keys = append(keys, map[string]string{"name": name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		return
	}
	if c.brokenRead != nil {
		c.brokenRead(w, r)
		return
	}
	parts := strings.Split(rest, "/")
	key := parts[0]
	if len(parts) == 3 && parts[1] == "versions" {
		var version int
		_, _ = fmt.Sscanf(parts[2], "%d", &version)
		if value, found := c.versions[key][version]; found {
			_ = json.NewEncoder(w).Encode(map[string]any{"value": b64(value), "version_id": version})
			return
		}
	} else if value, found := c.secrets[key]; found {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"name":    key,
			"version": map[string]any{"value": b64(value), "version_id": 3, "is_current": true},
		})
		return
	}
	w.WriteHeader(http.StatusNotFound)
	_ = json.NewEncoder(w).Encode(map[string]any{"status_text": "NOT_FOUND", "error_text": "secret " + key + " not found"})
}

func (c *fakeCloud) issueToken(w http.ResponseWriter, r *http.Request) {
	c.issued++
	if c.keystoneGone {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	body, _ := io.ReadAll(r.Body)
	if !strings.Contains(string(body), `"password":"`+password+`"`) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.Header().Set("X-Subject-Token", fmt.Sprintf("token-%d", c.issued))
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"catalog": []map[string]any{{
			"type":      "secrets-manager",
			"endpoints": []map[string]string{{"interface": "public", "url": c.server.URL + smPrefix}},
		}},
	}})
}

func TestSDKClientReadsSecretsFromCatalogAddress(t *testing.T) {
	cloud := startFakeCloud(t)
	cloud.secrets["db"] = `{"user":"admin","password":"s3cret"}`
	cloud.versions["db"] = map[int]string{1: "old-value"}
	provider := NewProvider()
	ctx := context.Background()

	client := cloud.client(t, provider, cloud.store())
	issued, paths, _ := cloud.seen()
	assert.Zero(t, issued, "NewClient sends no requests")
	assert.Empty(t, paths)

	got, err := client.GetSecret(ctx, remoteRef("db", "", "password"))
	require.NoError(t, err)
	assert.Equal(t, "s3cret", string(got))
	got, err = client.GetSecret(ctx, remoteRef("db", "1", ""))
	require.NoError(t, err)
	assert.Equal(t, "old-value", string(got))
	for _, ref := range []esv1.ExternalSecretDataRemoteRef{remoteRef("absent", "", ""), remoteRef("absent", "7", "")} {
		_, err = client.GetSecret(ctx, ref)
		require.ErrorIs(t, err, esv1.NoSecretErr)
	}
	_, err = cloud.client(t, provider, cloud.store()).GetSecret(ctx, remoteRef("db", "", ""))
	require.NoError(t, err)

	issued, paths, tokens := cloud.seen()
	assert.Equal(t, 1, issued, "the next client reuses the token")
	assert.Equal(t, smPrefix+"/v1/db", paths[0])
	assert.Equal(t, smPrefix+"/v1/db/versions/1", paths[1])
	for _, token := range tokens {
		assert.Equal(t, "token-1", token)
	}
}

func TestSDKClientReplacesRejectedToken(t *testing.T) {
	cloud := startFakeCloud(t)
	cloud.secrets["plain"] = "plain-value"
	client := cloud.client(t, NewProvider(), cloud.store())
	cloud.fail(http.StatusUnauthorized)

	got, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))

	require.NoError(t, err)
	assert.Equal(t, "plain-value", string(got))
	_, _, tokens := cloud.seen()
	assert.Equal(t, []string{"token-1", "token-2"}, tokens)
}

func TestSDKClientFollowsRetrySettings(t *testing.T) {
	for name, tt := range map[string]struct {
		maxRetries int32
		wantCalls  int
		wantErr    bool
	}{
		"retries enough": {maxRetries: 3, wantCalls: 4},
		"gives up":       {maxRetries: 1, wantCalls: 2, wantErr: true},
		"disabled":       {maxRetries: 0, wantCalls: 1, wantErr: true},
	} {
		t.Run(name, func(t *testing.T) {
			cloud := startFakeCloud(t)
			cloud.secrets["plain"] = "plain-value"
			store := cloud.store()
			interval := "1ms"
			store.Spec.RetrySettings = &esv1.SecretStoreRetrySettings{MaxRetries: &tt.maxRetries, RetryInterval: &interval}
			client := cloud.client(t, NewProvider(), store)
			cloud.fail(http.StatusInternalServerError, http.StatusBadGateway, http.StatusTooManyRequests)

			_, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))

			if tt.wantErr {
				require.Error(t, err)
				assert.NotErrorIs(t, err, esv1.NoSecretErr)
			} else {
				require.NoError(t, err)
			}
			_, paths, _ := cloud.seen()
			assert.Len(t, paths, tt.wantCalls)
		})
	}
}

func TestSDKClientValidate(t *testing.T) {
	cloud := startFakeCloud(t)

	result, err := cloud.client(t, NewProvider(), cloud.store()).Validate()

	require.NoError(t, err)
	assert.Equal(t, esv1.ValidationResultReady, result)
}

func TestSDKClientValidateWithWrongPassword(t *testing.T) {
	cloud := startFakeCloud(t)
	secret := credsSecret()
	secret.Data["password"] = []byte("wrong")
	kube := clientfake.NewClientBuilder().WithObjects(secret).Build()
	client, err := NewProvider().NewClient(context.Background(), cloud.store(), kube, testNamespace)
	require.NoError(t, err)

	result, err := client.Validate()

	require.ErrorIs(t, err, secretsmanagererrors.ErrInvalidCredentials)
	assert.Equal(t, esv1.ValidationResultError, result)
	_, paths, _ := cloud.seen()
	assert.Empty(t, paths)
}

func TestSDKClientWrongAuthURLIsNotNoSecret(t *testing.T) {
	cloud := startFakeCloud(t)
	store := cloud.store()
	store.Spec.Provider.Selectel.AuthURL = cloud.server.URL + "/wrong"
	client := cloud.client(t, NewProvider(), store)

	for _, version := range []string{"", "7"} {
		_, err := client.GetSecret(context.Background(), remoteRef("plain", version, ""))

		require.ErrorIs(t, err, secretsmanagererrors.ErrUnexpectedResponse)
		assert.NotErrorIs(t, err, esv1.NoSecretErr)
	}
}

// A 404 that is not an answer of the API must not read as a deleted secret: with deletionPolicy
// Delete that would remove the target Secret, and find would silently return fewer keys.
func TestSDKClientUnexpectedNotFoundIsNotNoSecret(t *testing.T) {
	for name, brokenRead := range map[string]func(c *fakeCloud) http.HandlerFunc{
		"text of a gateway": func(*fakeCloud) http.HandlerFunc {
			return http.NotFound
		},
		"empty body of a gateway": func(*fakeCloud) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }
		},
		// The API rejects the token and Keystone has no address to issue the next one.
		"Keystone": func(c *fakeCloud) http.HandlerFunc {
			return func(w http.ResponseWriter, _ *http.Request) {
				c.keystoneGone = true
				w.WriteHeader(http.StatusUnauthorized)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			for read, call := range map[string]func(esv1.SecretsClient) error{
				"latest": func(client esv1.SecretsClient) error {
					_, err := client.GetSecret(context.Background(), remoteRef("plain", "", ""))
					return err
				},
				"by number": func(client esv1.SecretsClient) error {
					_, err := client.GetSecret(context.Background(), remoteRef("plain", "7", ""))
					return err
				},
				"find": func(client esv1.SecretsClient) error {
					data, err := client.GetAllSecrets(context.Background(),
						esv1.ExternalSecretFind{Name: &esv1.FindName{RegExp: ".*"}})
					assert.Empty(t, data)
					return err
				},
			} {
				t.Run(read, func(t *testing.T) {
					cloud := startFakeCloud(t)
					cloud.secrets["plain"] = "plain-value"
					cloud.brokenRead = brokenRead(cloud)

					err := call(cloud.client(t, NewProvider(), cloud.store()))

					require.ErrorIs(t, err, secretsmanagererrors.ErrUnexpectedResponse)
					assert.NotErrorIs(t, err, esv1.NoSecretErr)
				})
			}
		})
	}
}
