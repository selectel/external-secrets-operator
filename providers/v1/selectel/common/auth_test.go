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

package common

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

// fakeKeystone answers POST /v3/auth/tokens like Keystone and records the request body.
type fakeKeystone struct {
	server  *httptest.Server
	calls   atomic.Int32
	expires func() time.Time
	body    atomic.Value
	status  int
	gate    <-chan struct{} // when set, answers wait until it is closed
}

func newFakeKeystone(t *testing.T, expires func() time.Time) *fakeKeystone {
	t.Helper()
	ks := &fakeKeystone{expires: expires, status: http.StatusCreated}
	ks.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v3/auth/tokens" {
			http.NotFound(w, r)
			return
		}
		n := ks.calls.Add(1)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		ks.body.Store(body)
		if ks.gate != nil {
			<-ks.gate
		}
		if ks.status != http.StatusCreated {
			w.WriteHeader(ks.status)
			return
		}
		w.Header().Set("X-Subject-Token", fmt.Sprintf("token-%d", n))
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"token": map[string]any{
			"expires_at": ks.expires().UTC().Format(time.RFC3339),
			"issued_at":  time.Now().UTC().Format(time.RFC3339),
		}})
	}))
	t.Cleanup(ks.server.Close)
	return ks
}

func (k *fakeKeystone) creds(password string) Credentials {
	return Credentials{
		AuthURL:   k.server.URL + "/v3",
		AccountID: "123456",
		ProjectID: "project-1",
		Username:  "svc",
		Password:  password,
	}
}

func TestTokenRequestIsProjectScoped(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()

	token, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)
	assert.Equal(t, "token-1", token)

	body := ks.body.Load().(map[string]any)
	auth := body["auth"].(map[string]any)
	user := auth["identity"].(map[string]any)["password"].(map[string]any)["user"].(map[string]any)
	assert.Equal(t, "svc", user["name"])
	assert.Equal(t, "123456", user["domain"].(map[string]any)["name"])
	project := auth["scope"].(map[string]any)["project"].(map[string]any)
	assert.Equal(t, "project-1", project["id"])
}

func TestTokenCacheHit(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()

	first, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)
	second, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)

	assert.Equal(t, first, second)
	assert.Equal(t, int32(1), ks.calls.Load())
}

func TestTokenCacheMissOnChangedCredentials(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()

	_, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)
	_, err = cache.Token(context.Background(), ks.creds("rotated"), nil)
	require.NoError(t, err)
	other := ks.creds("secret")
	other.ProjectID = "project-2"
	_, err = cache.Token(context.Background(), other, nil)
	require.NoError(t, err)

	assert.Equal(t, int32(3), ks.calls.Load())
}

func TestTokenCacheRefreshesNearExpiry(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()
	now := time.Now()
	cache.now = func() time.Time { return now }

	first, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)

	// Still outside the refresh margin: reused.
	now = now.Add(time.Hour - tokenRefreshMargin - time.Minute)
	_, err = cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)
	assert.Equal(t, int32(1), ks.calls.Load())

	// Inside the 5 minute margin before expires_at: a new token is requested.
	now = now.Add(2 * time.Minute)
	second, err := cache.Token(context.Background(), ks.creds("secret"), nil)
	require.NoError(t, err)
	assert.Equal(t, int32(2), ks.calls.Load())
	assert.NotEqual(t, first, second)
}

func TestTokenAuthFailure(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	ks.status = http.StatusUnauthorized
	cache := newKeystoneTokenCache()

	_, err := cache.Token(context.Background(), ks.creds("wrong-password"), nil)
	require.ErrorContains(t, err, "authentication failed")
	assert.NotContains(t, err.Error(), "wrong-password")
}

func TestCacheKeyDoesNotContainPassword(t *testing.T) {
	key := Credentials{AuthURL: "u", AccountID: "a", ProjectID: "p", Username: "n", Password: "hunter2"}.cacheKey()
	assert.NotContains(t, key, "hunter2")
}

// hangingServer accepts requests and never answers until released.
func hangingServer(t *testing.T) (url string, entered <-chan struct{}) {
	t.Helper()
	release := make(chan struct{})
	enteredCh := make(chan struct{}, 16)
	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		enteredCh <- struct{}{}
		<-release
	}))
	t.Cleanup(func() {
		close(release)
		server.Close()
	})
	return server.URL + "/v3", enteredCh
}

func TestTokenTimesOutOnUnresponsiveKeystone(t *testing.T) {
	authURL, _ := hangingServer(t)
	creds := Credentials{AuthURL: authURL, AccountID: "a", ProjectID: "p", Username: "u", Password: "pw"}

	start := time.Now()
	_, err := newKeystoneTokenCache().Token(context.Background(), creds, &http.Client{Timeout: 100 * time.Millisecond})

	require.ErrorContains(t, err, "authentication failed")
	assert.Less(t, time.Since(start), 3*time.Second)
}

func TestHangingKeystoneDoesNotBlockOtherKeys(t *testing.T) {
	hangingURL, entered := hangingServer(t)
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()
	hung := Credentials{AuthURL: hangingURL, AccountID: "a", ProjectID: "p", Username: "u", Password: "pw"}

	var wg sync.WaitGroup
	wg.Go(func() {
		_, _ = cache.Token(context.Background(), hung, &http.Client{Timeout: 2 * time.Second})
	})
	<-entered // the first request is in flight and holds its key lock

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	token, err := cache.Token(ctx, ks.creds("secret"), nil)

	require.NoError(t, err)
	assert.Equal(t, "token-1", token)
	wg.Wait()
}

func TestInvalidateKeepsNewerToken(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	cache := newKeystoneTokenCache()
	creds := ks.creds("secret")

	first, err := cache.Token(context.Background(), creds, nil)
	require.NoError(t, err)

	cache.Invalidate(creds, first)
	second, err := cache.Token(context.Background(), creds, nil)
	require.NoError(t, err)
	require.NotEqual(t, first, second)

	// A late 401 for the old token must not drop the token issued after it.
	cache.Invalidate(creds, first)
	third, err := cache.Token(context.Background(), creds, nil)
	require.NoError(t, err)
	assert.Equal(t, second, third)
	assert.EqualValues(t, 2, ks.calls.Load())
}

func TestConcurrentCallsShareOneFailedKeystoneRequest(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	ks.status = http.StatusUnauthorized
	release := make(chan struct{})
	ks.gate = release
	cache := newKeystoneTokenCache()
	creds := ks.creds("wrong-password")

	const callers = 5
	errs := make(chan error, callers)
	for range callers {
		go func() {
			_, err := cache.Token(context.Background(), creds, nil)
			errs <- err
		}()
	}
	// Let every caller join the flight before Keystone answers.
	require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	close(release)

	for range callers {
		require.ErrorContains(t, <-errs, "authentication failed")
	}
	assert.EqualValues(t, 1, ks.calls.Load())
}

func TestConcurrentCallsShareOneSuccessfulKeystoneRequest(t *testing.T) {
	ks := newFakeKeystone(t, func() time.Time { return time.Now().Add(time.Hour) })
	release := make(chan struct{})
	ks.gate = release
	cache := newKeystoneTokenCache()
	creds := ks.creds("secret")

	const callers = 8
	tokens := make(chan string, callers)
	errs := make(chan error, callers)
	for range callers {
		go func() {
			token, err := cache.Token(context.Background(), creds, nil)
			tokens <- token
			errs <- err
		}()
	}
	require.Eventually(t, func() bool { return ks.calls.Load() == 1 }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	close(release)

	for range callers {
		require.NoError(t, <-errs)
		assert.Equal(t, "token-1", <-tokens)
	}
	assert.EqualValues(t, 1, ks.calls.Load())
}

func credentialsSecret(namespace string, data map[string]string) *corev1.Secret {
	secret := &corev1.Secret{Data: map[string][]byte{}}
	secret.Name = "creds"
	secret.Namespace = namespace
	for k, v := range data {
		secret.Data[k] = []byte(v)
	}
	return secret
}

func testSpec() *esv1.SelectelProvider {
	return &esv1.SelectelProvider{
		ProjectID: "project-1",
		AccountID: "123456",
		Auth: esv1.SelectelAuth{SecretRef: esv1.SelectelAuthSecretRef{
			Username: esmeta.SecretKeySelector{Name: "creds", Key: "username"},
			Password: esmeta.SecretKeySelector{Name: "creds", Key: "password"},
		}},
	}
}

func TestResolveCredentials(t *testing.T) {
	ctx := context.Background()
	full := map[string]string{"username": "svc", "password": "pa55"}

	t.Run("default auth url", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credentialsSecret("ns", full)).Build()

		creds, err := ResolveCredentials(ctx, testSpec(), esv1.SecretStoreKind, "ns", kube)

		require.NoError(t, err)
		assert.Equal(t, Credentials{
			AuthURL: defaultAuthURL, AccountID: "123456", ProjectID: "project-1", Username: "svc", Password: "pa55",
		}, creds)
	})
	t.Run("custom auth url", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credentialsSecret("ns", full)).Build()
		spec := testSpec()
		spec.AuthURL = "https://keystone.example.com/v3"

		creds, err := ResolveCredentials(ctx, spec, esv1.SecretStoreKind, "ns", kube)

		require.NoError(t, err)
		assert.Equal(t, "https://keystone.example.com/v3", creds.AuthURL)
	})
	t.Run("cluster store reads the namespace of the reference", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credentialsSecret("creds-ns", full)).Build()
		spec := testSpec()
		credsNamespace := "creds-ns"
		spec.Auth.SecretRef.Username.Namespace = &credsNamespace
		spec.Auth.SecretRef.Password.Namespace = &credsNamespace

		creds, err := ResolveCredentials(ctx, spec, esv1.ClusterSecretStoreKind, "app-ns", kube)

		require.NoError(t, err)
		assert.Equal(t, "svc", creds.Username)
	})
	t.Run("missing secret", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().Build()
		_, err := ResolveCredentials(ctx, testSpec(), esv1.SecretStoreKind, "ns", kube)
		require.ErrorContains(t, err, "failed to read username")
	})
	t.Run("missing password key", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credentialsSecret("ns", map[string]string{"username": "svc"})).Build()
		_, err := ResolveCredentials(ctx, testSpec(), esv1.SecretStoreKind, "ns", kube)
		require.ErrorContains(t, err, "failed to read password")
	})
	t.Run("empty values", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().
			WithObjects(credentialsSecret("ns", map[string]string{"username": "svc", "password": ""})).Build()
		_, err := ResolveCredentials(ctx, testSpec(), esv1.SecretStoreKind, "ns", kube)
		require.ErrorContains(t, err, "must not be empty")
	})
}

func TestValidateSpecHonorsStoreKind(t *testing.T) {
	store := &esv1.SecretStore{}
	store.Kind = esv1.SecretStoreKind
	store.Namespace = "ns"
	require.NoError(t, ValidateSpec(store, testSpec()))

	spec := testSpec()
	spec.ProjectID = ""
	require.ErrorContains(t, ValidateSpec(store, spec), "projectID is required")

	cluster := &esv1.ClusterSecretStore{}
	cluster.Kind = esv1.ClusterSecretStoreKind
	require.ErrorContains(t, ValidateSpec(cluster, testSpec()), "namespace")
}
