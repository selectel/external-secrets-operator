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
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/selectel/secretsmanager-go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

const testNamespace = "default"

func selector(name, key string, namespace *string) esmeta.SecretKeySelector {
	return esmeta.SecretKeySelector{Name: name, Key: key, Namespace: namespace}
}

func validSpec() *esv1.SelectelProvider {
	return &esv1.SelectelProvider{
		ProjectID: "project-1",
		AccountID: "123456",
		Auth: esv1.SelectelAuth{SecretRef: esv1.SelectelAuthSecretRef{
			Username: selector("creds", "username", nil),
			Password: selector("creds", "password", nil),
		}},
	}
}

func secretStore(spec *esv1.SelectelProvider) *esv1.SecretStore {
	store := &esv1.SecretStore{
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: spec}},
	}
	store.Kind = esv1.SecretStoreKind
	store.Name = "store"
	store.Namespace = testNamespace
	return store
}

func clusterStore(spec *esv1.SelectelProvider) *esv1.ClusterSecretStore {
	store := &esv1.ClusterSecretStore{
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: spec}},
	}
	store.Kind = esv1.ClusterSecretStoreKind
	store.Name = "store"
	return store
}

func TestProviderMetadata(t *testing.T) {
	assert.Equal(t, esv1.SecretStoreFineCapabilities{
		esv1.CapabilityGetSecret,
		esv1.CapabilityGetSecretMap,
		esv1.CapabilityGetAllSecrets,
		esv1.CapabilityValidate,
	}, (&Provider{}).Capabilities(nil))
	assert.NotNil(t, ProviderSpec().Selectel)
	assert.Equal(t, esv1.MaintenanceStatusMaintained, MaintenanceStatus())
	assert.NotNil(t, NewProvider())
}

func TestValidateStore(t *testing.T) {
	ns := "other"
	tests := []struct {
		name    string
		store   esv1.GenericStore
		errText string
	}{
		{name: "valid store", store: secretStore(validSpec())},
		{name: "valid cluster store", store: clusterStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.Auth.SecretRef.Username.Namespace = &ns
			s.Auth.SecretRef.Password.Namespace = &ns
			return s
		}())},
		{name: "valid custom auth url", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.AuthURL = "https://keystone.example.com/v3"
			return s
		}())},
		{name: "nil store", store: nil, errText: "store is nil"},
		{name: "no provider", store: &esv1.SecretStore{}, errText: "provider selectel is nil"},
		{name: "no project", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.ProjectID = ""
			return s
		}()), errText: "projectID is required"},
		{name: "no account", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.AccountID = ""
			return s
		}()), errText: "accountID is required"},
		{name: "empty username ref", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.Auth.SecretRef.Username = esmeta.SecretKeySelector{}
			return s
		}()), errText: "username name and key are required"},
		{name: "empty password key", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.Auth.SecretRef.Password.Key = ""
			return s
		}()), errText: "password name and key are required"},
		{name: "bad auth url", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.AuthURL = "keystone"
			return s
		}()), errText: "authURL must be an absolute"},
		{name: "namespaced store with foreign namespace", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.Auth.SecretRef.Username.Namespace = &ns
			return s
		}()), errText: "auth.secretRef.username"},
		{name: "cluster store without namespace", store: clusterStore(validSpec()), errText: "namespace"},
		{name: "ca provider on store", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.CAProvider = &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt"}
			return s
		}())},
		{name: "ca provider namespace on store", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.CAProvider = &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt", Namespace: &ns}
			return s
		}()), errText: "caProvider.namespace must be empty"},
		{name: "ca provider without namespace on cluster store", store: clusterStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.Auth.SecretRef.Username.Namespace = &ns
			s.Auth.SecretRef.Password.Namespace = &ns
			s.CAProvider = &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt"}
			return s
		}()), errText: "caProvider.namespace is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := (&Provider{}).ValidateStore(tt.store)
			if tt.errText == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errText)
		})
	}
}

// recordedClient is what the provider built one SDK client from.
type recordedClient struct {
	key        clientKey
	httpClient *http.Client
}

// recordingProvider is a provider that builds fake SDK clients and records what they were built from.
func recordingProvider() (*Provider, *[]recordedClient) {
	built := &[]recordedClient{}
	provider := newProvider(clientCacheSize)
	provider.newAPI = func(key clientKey, httpClient *http.Client) (secretsAPI, error) {
		*built = append(*built, recordedClient{key: key, httpClient: httpClient})
		return &fakeAPI{}, nil
	}
	return provider, built
}

func credsSecret() *corev1.Secret {
	secret := &corev1.Secret{
		Data: map[string][]byte{"username": []byte("svc"), "password": []byte("pa55")},
	}
	secret.Name = "creds"
	secret.Namespace = testNamespace
	return secret
}

func TestNewClient(t *testing.T) {
	provider, built := recordingProvider()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()

	client, err := provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)

	require.NoError(t, err)
	assert.IsType(t, &Client{}, client)
	require.Len(t, *built, 1)
	assert.Equal(t, secretsmanager.ServiceUserCredentials{
		AccountID: "123456", ProjectID: "project-1", Username: "svc", Password: "pa55",
	}, (*built)[0].key.user)
	assert.Empty(t, (*built)[0].key.authURL, "an empty authURL is left to the SDK default")
	assert.Equal(t, secretsmanager.RetryPolicy{
		MaxRetries: common.DefaultMaxRetries, Interval: common.DefaultRetryInterval,
	}, (*built)[0].key.policy)
}

func TestNewClientPassesAuthURL(t *testing.T) {
	provider, built := recordingProvider()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	spec := validSpec()
	spec.AuthURL = "https://keystone.example.com/v3"

	_, err := provider.NewClient(context.Background(), secretStore(spec), kube, testNamespace)

	require.NoError(t, err)
	require.Len(t, *built, 1)
	assert.Equal(t, spec.AuthURL, (*built)[0].key.authURL)
}

// sdkAPI returns the SDK client behind a provider client.
func sdkAPI(t *testing.T, client esv1.SecretsClient, err error) secretsAPI {
	t.Helper()
	require.NoError(t, err)
	return client.(*Client).api
}

func TestNewClientSharesSDKClientPerCredentials(t *testing.T) {
	ctx := context.Background()
	provider, built := recordingProvider()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	other := secretStore(validSpec())
	other.Name, other.ResourceVersion = "other", "7"

	first, err := provider.NewClient(ctx, secretStore(validSpec()), kube, testNamespace)
	firstAPI := sdkAPI(t, first, err)
	second, err := provider.NewClient(ctx, secretStore(validSpec()), kube, testNamespace)
	assert.Same(t, firstAPI, sdkAPI(t, second, err), "reconciliations share the SDK client")
	third, err := provider.NewClient(ctx, other, kube, testNamespace)
	assert.Same(t, firstAPI, sdkAPI(t, third, err), "stores with equal settings share the SDK client")

	assert.NotSame(t, first, second, "the cache of read secrets is not shared")
	assert.Len(t, *built, 1)
}

func TestNewClientConcurrentCallsShareOneSDKClient(t *testing.T) {
	provider, built := recordingProvider()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	const callers = 16

	apis := make([]secretsAPI, callers)
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			client, err := provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
			if assert.NoError(t, err) {
				apis[i] = client.(*Client).api
			}
		})
	}
	wg.Wait()

	assert.Len(t, *built, 1)
	for _, api := range apis {
		assert.Same(t, apis[0], api)
	}
}

func TestNewClientBuildsNewSDKClientForChangedSettings(t *testing.T) {
	ctx := context.Background()
	retries, interval := int32(4), "2s"
	secret := func(password string) *corev1.Secret {
		s := credsSecret()
		s.Data["password"] = []byte(password)
		return s
	}
	tests := []struct {
		name     string
		password string
		change   func(*esv1.SecretStore)
	}{
		{name: "password", password: "rotated"},
		{name: "authURL", change: func(s *esv1.SecretStore) { s.Spec.Provider.Selectel.AuthURL = "https://keystone.example.com/v3" }},
		{name: "projectID", change: func(s *esv1.SecretStore) { s.Spec.Provider.Selectel.ProjectID = "project-2" }},
		{name: "accountID", change: func(s *esv1.SecretStore) { s.Spec.Provider.Selectel.AccountID = "654321" }},
		{name: "caBundle", change: func(s *esv1.SecretStore) { s.Spec.Provider.Selectel.CABundle = testCAPEM(t) }},
		{name: "maxRetries", change: func(s *esv1.SecretStore) {
			s.Spec.RetrySettings = &esv1.SecretStoreRetrySettings{MaxRetries: &retries}
		}},
		{name: "retryInterval", change: func(s *esv1.SecretStore) {
			s.Spec.RetrySettings = &esv1.SecretStoreRetrySettings{RetryInterval: &interval}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider, built := recordingProvider()
			kube := clientfake.NewClientBuilder().WithObjects(secret("pa55")).Build()
			first, err := provider.NewClient(ctx, secretStore(validSpec()), kube, testNamespace)
			firstAPI := sdkAPI(t, first, err)

			store := secretStore(validSpec())
			if tt.change != nil {
				tt.change(store)
			}
			if tt.password != "" {
				kube = clientfake.NewClientBuilder().WithObjects(secret(tt.password)).Build()
			}
			second, err := provider.NewClient(ctx, store, kube, testNamespace)

			assert.NotSame(t, firstAPI, sdkAPI(t, second, err))
			assert.Len(t, *built, 2)
		})
	}
}

func TestEvictedSDKClientClosesIdleConnections(t *testing.T) {
	var closed atomic.Int32
	sm := newFakeCloud(t)
	sm.server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed.Add(1)
		}
	}
	sm.server.Start()
	provider := newProvider(1)
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()

	client, err := provider.NewClient(context.Background(), sm.store(), kube, testNamespace)
	require.NoError(t, err)
	_, err = client.Validate()
	require.NoError(t, err)
	require.Zero(t, closed.Load(), "the connection stays open for the next request")

	evicting := sm.store()
	evicting.Spec.Provider.Selectel.ProjectID = "project-2"
	_, err = provider.NewClient(context.Background(), evicting, kube, testNamespace)
	require.NoError(t, err)

	assert.Eventually(t, func() bool { return closed.Load() == 1 }, 5*time.Second, 10*time.Millisecond,
		"the idle connection of the evicted client is closed")
}

func TestNewClientErrors(t *testing.T) {
	ctx := context.Background()
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	t.Run("missing credentials secret", func(t *testing.T) {
		provider, _ := recordingProvider()
		_, err := provider.NewClient(ctx, secretStore(validSpec()), clientfake.NewClientBuilder().Build(), testNamespace)
		require.ErrorContains(t, err, "username")
	})
	t.Run("invalid spec", func(t *testing.T) {
		provider, built := recordingProvider()
		spec := validSpec()
		spec.ProjectID = ""
		_, err := provider.NewClient(ctx, secretStore(spec), kube, testNamespace)
		require.ErrorContains(t, err, "invalid store")
		assert.Empty(t, *built)
	})
	t.Run("invalid ca bundle", func(t *testing.T) {
		provider, built := recordingProvider()
		spec := validSpec()
		spec.CABundle = []byte("not a certificate")
		_, err := provider.NewClient(ctx, secretStore(spec), kube, testNamespace)
		require.ErrorContains(t, err, "ca bundle")
		assert.Empty(t, *built)
	})
	t.Run("SDK client failure is not cached", func(t *testing.T) {
		provider, _ := recordingProvider()
		calls := 0
		provider.newAPI = func(clientKey, *http.Client) (secretsAPI, error) {
			calls++
			return nil, errors.New("sdk failure")
		}
		for range 2 {
			_, err := provider.NewClient(ctx, secretStore(validSpec()), kube, testNamespace)
			require.ErrorContains(t, err, "sdk failure")
		}
		assert.Equal(t, 2, calls)
	})
	t.Run("no provider", func(t *testing.T) {
		provider, _ := recordingProvider()
		_, err := provider.NewClient(ctx, &esv1.SecretStore{}, nil, testNamespace)
		require.ErrorContains(t, err, "provider selectel is nil")
	})
}

func TestValidateStoreRejectsInvalidRetrySettings(t *testing.T) {
	bad, negative := "soon", int32(-1)
	for name, settings := range map[string]*esv1.SecretStoreRetrySettings{
		"bad interval":     {RetryInterval: &bad},
		"negative retries": {MaxRetries: &negative},
	} {
		t.Run(name, func(t *testing.T) {
			store := secretStore(validSpec())
			store.Spec.RetrySettings = settings
			_, err := (&Provider{}).ValidateStore(store)
			require.ErrorContains(t, err, "retrySettings")
		})
	}
}

// testCAPEM returns the PEM certificate of a throwaway TLS server.
func testCAPEM(t *testing.T) []byte {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

func TestNewClientUsesCABundle(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	caSecret := &corev1.Secret{Data: map[string][]byte{"ca.crt": caPEM}}
	caSecret.Name = "ca"
	caSecret.Namespace = testNamespace
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret(), caSecret).Build()

	for name, change := range map[string]func(*esv1.SelectelProvider){
		"caBundle": func(s *esv1.SelectelProvider) { s.CABundle = caPEM },
		"caProvider": func(s *esv1.SelectelProvider) {
			s.CAProvider = &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			provider, built := recordingProvider()
			spec := validSpec()
			change(spec)

			_, err := provider.NewClient(context.Background(), secretStore(spec), kube, testNamespace)

			require.NoError(t, err)
			resp, err := (*built)[0].httpClient.Get(server.URL)
			require.NoError(t, err)
			_ = resp.Body.Close()
		})
	}
}

func TestNewClientClusterSecretStoreReadsCredentialsFromRefNamespace(t *testing.T) {
	credsNamespace := "creds-ns"
	provider, built := recordingProvider()
	secret := credsSecret()
	secret.Namespace = credsNamespace
	secret.Data["username"] = []byte("cluster-svc")
	kube := clientfake.NewClientBuilder().WithObjects(secret).Build()

	t.Run("namespace of the reference", func(t *testing.T) {
		spec := validSpec()
		spec.Auth.SecretRef.Username.Namespace = &credsNamespace
		spec.Auth.SecretRef.Password.Namespace = &credsNamespace

		_, err := provider.NewClient(context.Background(), clusterStore(spec), kube, "app-ns")

		require.NoError(t, err)
		require.Len(t, *built, 1)
		assert.Equal(t, "cluster-svc", (*built)[0].key.user.Username)
		assert.Equal(t, "pa55", (*built)[0].key.user.Password)
	})
	t.Run("reference without namespace", func(t *testing.T) {
		_, err := provider.NewClient(context.Background(), clusterStore(validSpec()), kube, "app-ns")

		require.ErrorContains(t, err, "namespace")
	})
}
