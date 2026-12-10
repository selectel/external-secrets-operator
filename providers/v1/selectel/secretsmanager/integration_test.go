//go:build integration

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
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gophercloud/gophercloud/v2"
	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/service/secrets"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

// The tests run against the real Selectel Secrets Manager and are configured through the
// environment; without the required variables they are skipped:
//
//	SELECTEL_USERNAME, SELECTEL_PASSWORD, SELECTEL_ACCOUNT_ID, SELECTEL_PROJECT_ID
//	SELECTEL_AUTH_URL, SELECTEL_API_URL (optional, the defaults of the provider are used)
//
// Run: go test -tags integration -run Integration -count=1 -v ./secretsmanager/
const (
	envUsername  = "SELECTEL_USERNAME"
	envPassword  = "SELECTEL_PASSWORD"
	envAccountID = "SELECTEL_ACCOUNT_ID"
	envProjectID = "SELECTEL_PROJECT_ID"
	envAuthURL   = "SELECTEL_AUTH_URL"
	envAPIURL    = "SELECTEL_API_URL"

	integrationTimeout = 2 * time.Minute
	keystoneTokensPath = "/auth/tokens"
)

type integrationEnv struct {
	username, password, accountID, projectID, authURL, apiURL string
}

func loadIntegrationEnv(t *testing.T) integrationEnv {
	t.Helper()
	env := integrationEnv{
		username:  os.Getenv(envUsername),
		password:  os.Getenv(envPassword),
		accountID: os.Getenv(envAccountID),
		projectID: os.Getenv(envProjectID),
		authURL:   os.Getenv(envAuthURL),
		apiURL:    os.Getenv(envAPIURL),
	}
	var missing []string
	for _, required := range []struct{ name, value string }{
		{envUsername, env.username}, {envPassword, env.password}, {envAccountID, env.accountID}, {envProjectID, env.projectID},
	} {
		if required.value == "" {
			missing = append(missing, required.name)
		}
	}
	if len(missing) > 0 {
		t.Skipf("Selectel integration test skipped: set %s (and optionally %s, %s) to run it against the real API",
			strings.Join(missing, ", "), envAuthURL, envAPIURL)
	}
	return env
}

func (e integrationEnv) spec() *esv1.SelectelProvider {
	spec := validSpec()
	spec.AccountID, spec.ProjectID, spec.AuthURL, spec.APIURL = e.accountID, e.projectID, e.authURL, e.apiURL
	return spec
}

// credsSecret returns the credentials Secret referenced by the store.
func (e integrationEnv) credsSecret(password string) *corev1.Secret {
	secret := &corev1.Secret{Data: map[string][]byte{"username": []byte(e.username), "password": []byte(password)}}
	secret.Name, secret.Namespace = "creds", testNamespace
	return secret
}

// countingTransport counts the Keystone token requests.
type countingTransport struct {
	next   http.RoundTripper
	tokens atomic.Int32
}

func (c *countingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, keystoneTokensPath) {
		c.tokens.Add(1)
	}
	return c.next.RoundTrip(r) //nolint:wrapcheck // transparent wrapper.
}

// newIntegrationProvider returns the provider that counts its Keystone token requests. The token
// cache is the shared common.Tokens() one, so tests only assert that no new requests are made.
func newIntegrationProvider(t *testing.T) (*Provider, *countingTransport) {
	t.Helper()
	base, err := common.NewHTTPClient(nil)
	require.NoError(t, err)
	transport := &countingTransport{next: base.Transport}
	provider := &Provider{
		tokens: common.Tokens(),
		newAPI: newSDKClient,
		newHTTPFn: func([]byte) (*http.Client, error) {
			return &http.Client{Transport: transport, Timeout: base.Timeout}, nil
		},
	}
	return provider, transport
}

func (e integrationEnv) newClient(ctx context.Context, t *testing.T, provider *Provider, password string) (esv1.SecretsClient, error) {
	t.Helper()
	kube := clientfake.NewClientBuilder().WithObjects(e.credsSecret(password)).Build()
	return provider.NewClient(ctx, secretStore(e.spec()), kube, testNamespace)
}

// writer is the full SDK client: the provider itself is read-only, so test data is written directly.
func (e integrationEnv) writer(ctx context.Context, t *testing.T) secrets.Service {
	t.Helper()
	httpClient, err := common.NewHTTPClient(nil)
	require.NoError(t, err)
	creds, err := common.ResolveCredentials(ctx, e.spec(), esv1.SecretStoreKind, testNamespace,
		clientfake.NewClientBuilder().WithObjects(e.credsSecret(e.password)).Build())
	require.NoError(t, err)
	token, err := common.Tokens().Token(ctx, creds, httpClient)
	require.NoError(t, err, "cannot get a Keystone token with the configured credentials")
	opts := []secretsmanager.ClientOption{
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: token}),
		secretsmanager.WithCustomHTTPClient(httpClient),
	}
	if e.apiURL != "" {
		opts = append(opts, secretsmanager.WithCustomURLSecrets(e.apiURL))
	}
	sdk, err := secretsmanager.New(opts...)
	require.NoError(t, err)
	return *sdk.Secrets
}

// uniqueName returns a secret name that cannot clash with other runs.
func uniqueName(t *testing.T) string {
	t.Helper()
	suffix := make([]byte, 4)
	_, err := rand.Read(suffix)
	require.NoError(t, err)
	return "eso-e2e-" + hex.EncodeToString(suffix)
}

// createSecret creates a secret and registers its deletion.
func createSecret(ctx context.Context, t *testing.T, writer secrets.Service, name, value string) {
	t.Helper()
	require.NoError(t, writer.Create(ctx, secrets.UserSecret{Key: name, Value: value}))
	t.Cleanup(func() {
		cleanupCtx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
		defer cancel()
		if err := writer.Delete(cleanupCtx, name); err != nil {
			t.Errorf("failed to delete test secret %q, remove it manually: %v", name, err)
		}
	})
}

func TestIntegrationReadSecrets(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
	defer cancel()
	writer := env.writer(ctx, t)
	provider, _ := newIntegrationProvider(t)

	name := uniqueName(t)
	const (
		first  = `{"user":"admin","password":"s3cret","nested":{"a":1}}`
		second = `{"user":"root","password":"n3w"}`
	)
	createSecret(ctx, t, writer, name, first)
	created, err := writer.CreateVersion(ctx, name, second, true)
	require.NoError(t, err)
	require.EqualValues(t, 2, created.VersionID, "the new secret must get version 2 after CreateVersion")

	client, err := env.newClient(ctx, t, provider, env.password)
	require.NoError(t, err)

	t.Run("validate", func(t *testing.T) {
		result, err := client.Validate()
		require.NoError(t, err)
		assert.Equal(t, esv1.ValidationResultReady, result)
	})
	t.Run("latest", func(t *testing.T) {
		for _, version := range []string{"", "latest"} {
			got, err := client.GetSecret(ctx, remoteRef(name, version, ""))
			require.NoError(t, err)
			assert.JSONEq(t, second, string(got))
		}
	})
	t.Run("by version number", func(t *testing.T) {
		got, err := client.GetSecret(ctx, remoteRef(name, "1", ""))
		require.NoError(t, err)
		assert.JSONEq(t, first, string(got))
		got, err = client.GetSecret(ctx, remoteRef(name, "2", ""))
		require.NoError(t, err)
		assert.JSONEq(t, second, string(got))
	})
	t.Run("property", func(t *testing.T) {
		got, err := client.GetSecret(ctx, remoteRef(name, "", "user"))
		require.NoError(t, err)
		assert.Equal(t, "root", string(got))
		got, err = client.GetSecret(ctx, remoteRef(name, "1", "nested.a"))
		require.NoError(t, err)
		assert.Equal(t, "1", string(got))
	})
	t.Run("secret map", func(t *testing.T) {
		got, err := client.GetSecretMap(ctx, remoteRef(name, "", ""))
		require.NoError(t, err)
		assert.Equal(t, map[string][]byte{"user": []byte("root"), "password": []byte("n3w")}, got)
	})
	t.Run("missing property", func(t *testing.T) {
		_, err := client.GetSecret(ctx, remoteRef(name, "", "absent"))
		require.ErrorContains(t, err, "not found")
		assert.NotErrorIs(t, err, esv1.NoSecretErr)
	})
}

// The 404 format of the live API is what the provider relies on to return NoSecretErr.
func TestIntegrationNotFound(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
	defer cancel()
	writer := env.writer(ctx, t)
	provider, _ := newIntegrationProvider(t)
	client, err := env.newClient(ctx, t, provider, env.password)
	require.NoError(t, err)

	missing := uniqueName(t)
	_, err = client.GetSecret(ctx, remoteRef(missing, "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)
	_, err = client.GetSecret(ctx, remoteRef(missing, "1", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)
	_, err = client.GetSecretMap(ctx, remoteRef(missing, "", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)

	// A missing version of an existing secret is a missing secret as well.
	name := uniqueName(t)
	createSecret(ctx, t, writer, name, `{"k":"v"}`)
	_, err = client.GetSecret(ctx, remoteRef(name, "99", ""))
	require.ErrorIs(t, err, esv1.NoSecretErr)
}

func TestIntegrationWrongPassword(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
	defer cancel()
	provider, _ := newIntegrationProvider(t)

	client, err := env.newClient(ctx, t, provider, env.password+"-wrong")
	require.Error(t, err)
	assert.True(t, gophercloud.ResponseCodeIs(err, http.StatusUnauthorized), "wrong password must be rejected with 401: %v", err)
	assert.Nil(t, client)
	assert.NotContains(t, err.Error(), env.password, "the error must not leak the password")
}

func TestIntegrationTokenCache(t *testing.T) {
	env := loadIntegrationEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), integrationTimeout)
	defer cancel()
	provider, transport := newIntegrationProvider(t)

	client, err := env.newClient(ctx, t, provider, env.password)
	require.NoError(t, err)
	afterFirst := transport.tokens.Load()
	assert.LessOrEqual(t, afterFirst, int32(1), "the first client takes at most one token: the cache may already hold it")

	for range 3 {
		again, err := env.newClient(ctx, t, provider, env.password)
		require.NoError(t, err)
		result, err := again.Validate()
		require.NoError(t, err)
		assert.Equal(t, esv1.ValidationResultReady, result)
	}
	result, err := client.Validate()
	require.NoError(t, err)
	assert.Equal(t, esv1.ValidationResultReady, result)
	assert.Equal(t, afterFirst, transport.tokens.Load(), "the cached token must serve repeated clients")
}
