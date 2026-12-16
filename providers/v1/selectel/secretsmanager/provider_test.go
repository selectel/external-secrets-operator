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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
	"github.com/external-secrets/external-secrets/runtime/cache"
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
		{name: "valid custom urls", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.AuthURL = "https://keystone.example.com/v3"
			s.APIURL = "https://sm.example.com/secrets-manager/"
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
		{name: "bad api url", store: secretStore(func() *esv1.SelectelProvider {
			s := validSpec()
			s.APIURL = "ftp://x"
			return s
		}()), errText: "apiURL must be an absolute"},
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

type recordingTokens struct {
	gotStore common.StoreRef
	got      common.Credentials
	token    string
	err      error

	invalidated      []string
	invalidatedStore common.StoreRef
}

func (r *recordingTokens) Token(_ context.Context, store common.StoreRef, creds common.Credentials, _ *http.Client) (string, error) {
	r.gotStore, r.got = store, creds
	return r.token, r.err
}

func (r *recordingTokens) Invalidate(store common.StoreRef, rejected string) {
	r.invalidatedStore = store
	r.invalidated = append(r.invalidated, rejected)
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
	var gotToken, gotURL string
	tokens := &recordingTokens{token: "tok"}
	provider := &Provider{
		tokens: tokens,
		newAPI: func(token, apiURL string, _ *http.Client) (secretsAPI, error) {
			gotToken, gotURL = token, apiURL
			return &fakeAPI{}, nil
		},
		newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
	}
	spec := validSpec()
	spec.APIURL = "https://sm.example.com/"
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()

	client, err := provider.NewClient(context.Background(), secretStore(spec), kube, testNamespace)
	require.NoError(t, err)
	assert.IsType(t, &Client{}, client)
	assert.Equal(t, "tok", gotToken)
	assert.Equal(t, "https://sm.example.com/", gotURL)
	assert.Equal(t, common.Credentials{
		AuthURL: "https://cloud.api.selcloud.ru/identity/v3", AccountID: "123456", ProjectID: "project-1", Username: "svc", Password: "pa55",
	}, tokens.got)
}

func TestNewClientCachesTokenByStoreAndResourceVersion(t *testing.T) {
	tokens := &recordingTokens{token: "token-1"}
	provider := &Provider{
		tokens:    tokens,
		newAPI:    func(string, string, *http.Client) (secretsAPI, error) { return &fakeAPI{}, nil },
		newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
	}
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()

	t.Run("store", func(t *testing.T) {
		store := secretStore(validSpec())
		store.ResourceVersion = "42"
		_, err := provider.NewClient(context.Background(), store, kube, testNamespace)
		require.NoError(t, err)
		assert.Equal(t, cache.Key{Name: "store", Namespace: testNamespace, Kind: esv1.SecretStoreKind}, tokens.gotStore.Key)
		assert.Equal(t, "42", tokens.gotStore.Version)
	})
	t.Run("cluster store is the same for every namespace", func(t *testing.T) {
		spec := validSpec()
		credsNamespace := testNamespace
		spec.Auth.SecretRef.Username.Namespace = &credsNamespace
		spec.Auth.SecretRef.Password.Namespace = &credsNamespace
		_, err := provider.NewClient(context.Background(), clusterStore(spec), kube, "app-ns")
		require.NoError(t, err)
		assert.Equal(t, cache.Key{Name: "store", Kind: esv1.ClusterSecretStoreKind}, tokens.gotStore.Key)
	})
	t.Run("a rejected token is invalidated in the same store", func(t *testing.T) {
		api := &fakeAPI{listErr: secretsmanagererrors.Error{Err: secretsmanagererrors.ErrAuthTokenUnathorized}}
		unauthorized := &Provider{
			tokens:    tokens,
			newAPI:    func(string, string, *http.Client) (secretsAPI, error) { return api, nil },
			newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
		}
		store := secretStore(validSpec())
		store.ResourceVersion = "43"
		client, err := unauthorized.NewClient(context.Background(), store, kube, testNamespace)
		require.NoError(t, err)
		_, err = client.Validate()
		require.Error(t, err)
		assert.Equal(t, tokens.gotStore, tokens.invalidatedStore)
	})
}

func TestNewClientErrors(t *testing.T) {
	newProvider := func(tokens common.TokenSource) *Provider {
		return &Provider{
			tokens:    tokens,
			newAPI:    func(string, string, *http.Client) (secretsAPI, error) { return &fakeAPI{}, nil },
			newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
		}
	}
	t.Run("missing credentials secret", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().Build()
		provider := newProvider(&recordingTokens{})
		_, err := provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
		require.ErrorContains(t, err, "username")
	})
	t.Run("keystone failure", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
		tokens := &recordingTokens{err: errors.New("keystone down")}
		_, err := newProvider(tokens).NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
		require.ErrorContains(t, err, "keystone down")
	})
	t.Run("invalid spec fails before any network call", func(t *testing.T) {
		kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
		tokens := &recordingTokens{token: "tok"}
		spec := validSpec()
		spec.ProjectID = ""
		_, err := newProvider(tokens).NewClient(context.Background(), secretStore(spec), kube, testNamespace)
		require.ErrorContains(t, err, "invalid store")
		assert.Equal(t, common.Credentials{}, tokens.got, "Keystone is not called")
	})
	t.Run("no provider", func(t *testing.T) {
		_, err := newProvider(&recordingTokens{}).NewClient(context.Background(), &esv1.SecretStore{}, nil, testNamespace)
		require.ErrorContains(t, err, "provider selectel is nil")
	})
}

func TestUnauthorizedInvalidatesCachedToken(t *testing.T) {
	var gotToken string
	tokens := &recordingTokens{token: "token-1"}
	api := &fakeAPI{listErr: secretsmanagererrors.Error{Err: secretsmanagererrors.ErrAuthTokenUnathorized}}
	provider := &Provider{
		tokens: tokens,
		newAPI: func(token string, _ string, _ *http.Client) (secretsAPI, error) {
			gotToken = token
			return api, nil
		},
		newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
	}
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret()).Build()
	newClient := func() esv1.SecretsClient {
		client, err := provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
		require.NoError(t, err)
		return client
	}

	client := newClient()
	require.Equal(t, "token-1", gotToken)

	result, err := client.Validate()
	require.Error(t, err)
	assert.Equal(t, esv1.ValidationResultError, result)
	assert.Equal(t, []string{"token-1"}, tokens.invalidated, "the rejected token is invalidated")

	tokens.token = "token-2"
	newClient()
	assert.Equal(t, "token-2", gotToken, "after 401 the next client gets a new token")
}

// testCAPEM returns the PEM certificate of a throwaway TLS server.
func testCAPEM(t *testing.T) []byte {
	t.Helper()
	server := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(server.Close)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
}

func TestNewClientPassesCABundleToHTTPClient(t *testing.T) {
	var gotCA []byte
	provider := &Provider{
		tokens: &recordingTokens{token: "tok"},
		newAPI: func(string, string, *http.Client) (secretsAPI, error) { return &fakeAPI{}, nil },
		newHTTPFn: func(_ common.StoreRef, ca []byte) (*http.Client, error) {
			gotCA = ca
			return &http.Client{}, nil
		},
	}
	inline := testCAPEM(t)
	fromSecret := testCAPEM(t)
	caSecret := &corev1.Secret{Data: map[string][]byte{"ca.crt": fromSecret}}
	caSecret.Name = "ca"
	caSecret.Namespace = testNamespace
	kube := clientfake.NewClientBuilder().WithObjects(credsSecret(), caSecret).Build()

	t.Run("caBundle", func(t *testing.T) {
		spec := validSpec()
		spec.CABundle = inline
		_, err := provider.NewClient(context.Background(), secretStore(spec), kube, testNamespace)
		require.NoError(t, err)
		assert.Equal(t, inline, gotCA)
	})
	t.Run("caProvider", func(t *testing.T) {
		spec := validSpec()
		spec.CAProvider = &esv1.CAProvider{Type: esv1.CAProviderTypeSecret, Name: "ca", Key: "ca.crt"}
		_, err := provider.NewClient(context.Background(), secretStore(spec), kube, testNamespace)
		require.NoError(t, err)
		assert.Equal(t, fromSecret, gotCA)
	})
	t.Run("none", func(t *testing.T) {
		_, err := provider.NewClient(context.Background(), secretStore(validSpec()), kube, testNamespace)
		require.NoError(t, err)
		assert.Empty(t, gotCA)
	})
}

func TestNewClientClusterSecretStoreReadsCredentialsFromRefNamespace(t *testing.T) {
	credsNamespace := "creds-ns"
	tokens := &recordingTokens{token: "tok"}
	provider := &Provider{
		tokens:    tokens,
		newAPI:    func(string, string, *http.Client) (secretsAPI, error) { return &fakeAPI{}, nil },
		newHTTPFn: func(common.StoreRef, []byte) (*http.Client, error) { return &http.Client{}, nil },
	}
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
		assert.Equal(t, "cluster-svc", tokens.got.Username)
		assert.Equal(t, "pa55", tokens.got.Password)
	})
	t.Run("reference without namespace", func(t *testing.T) {
		_, err := provider.NewClient(context.Background(), clusterStore(validSpec()), kube, "app-ns")

		require.ErrorContains(t, err, "namespace")
	})
}
