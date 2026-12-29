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

// Package secretsmanager implements the Selectel Secrets Manager provider.
package secretsmanager

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync"

	lru "github.com/hashicorp/golang-lru/v2"
	"github.com/selectel/secretsmanager-go"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

const errSelectelProvider = "selectel provider: %w"

var _ esv1.Provider = &Provider{}

// clientCacheSize bounds the SDK clients kept by the provider. When a cluster uses more combinations of
// credentials, CA and retry settings, the least recently used one only gets a new client and token.
const clientCacheSize = 1 << 9

// newSecretsAPI builds the Secrets Manager SDK client of a service user.
type newSecretsAPI func(
	user secretsmanager.ServiceUserCredentials, policy secretsmanager.RetryPolicy, httpClient *http.Client,
) (secretsAPI, error)

// clientKey is everything an SDK client is built from: a change of any of it gets a new client.
type clientKey struct {
	user     secretsmanager.ServiceUserCredentials
	caBundle string
	policy   secretsmanager.RetryPolicy
}

// sdkClient is a cached SDK client and the HTTP client it sends requests with.
type sdkClient struct {
	api        secretsAPI
	httpClient *http.Client
}

// Provider implements the Selectel Secrets Manager provider.
type Provider struct {
	newAPI newSecretsAPI

	// clients keeps the SDK clients, which hold the Keystone token, so that it is reused across
	// reconciliations.
	clients *lru.Cache[clientKey, sdkClient]
	mu      sync.Mutex // makes the lookup and the creation of a client one step
}

// NewProvider constructs a new Selectel provider.
func NewProvider() esv1.Provider {
	return newProvider(clientCacheSize)
}

func newProvider(size int) *Provider {
	clients, err := lru.NewWithEvict(size, func(_ clientKey, client sdkClient) {
		client.httpClient.CloseIdleConnections()
	})
	if err != nil {
		panic(fmt.Sprintf("selectel provider: client cache: %v", err)) // only a non-positive size
	}
	return &Provider{newAPI: newSDKClient, clients: clients}
}

// ProviderSpec returns a sample Selectel provider spec.
func ProviderSpec() *esv1.SecretStoreProvider {
	return &esv1.SecretStoreProvider{
		Selectel: &esv1.SelectelProvider{},
	}
}

// MaintenanceStatus returns the maintenance status of the Selectel provider.
func MaintenanceStatus() esv1.MaintenanceStatus {
	return esv1.MaintenanceStatusMaintained
}

// Capabilities returns the SecretsClient methods this provider implements: it is read-only.
func (p *Provider) Capabilities(_ esv1.GenericStore) esv1.SecretStoreFineCapabilities {
	return esv1.SecretStoreFineCapabilities{
		esv1.CapabilityGetSecret,
		esv1.CapabilityGetSecretMap,
		esv1.CapabilityGetAllSecrets,
		esv1.CapabilityValidate,
	}
}

// ValidateStore validates the Selectel store configuration.
func (p *Provider) ValidateStore(store esv1.GenericStore) (admission.Warnings, error) {
	spec, err := getSpec(store)
	if err != nil {
		return nil, err
	}
	if err := common.ValidateSpec(store, spec); err != nil {
		return nil, err
	}
	if _, err := common.NewRetryPolicy(store.GetSpec().RetrySettings); err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	return nil, nil
}

// NewClient creates a new Selectel Secrets Manager client. It sends no requests to Selectel: the SDK
// issues the token on the first request.
func (p *Provider) NewClient(
	ctx context.Context, store esv1.GenericStore, kube client.Client, namespace string,
) (esv1.SecretsClient, error) {
	// The admission webhook may be disabled or the store may predate it, so the spec is checked here
	// as well: an invalid store fails with the validation message, not with a later lookup error.
	if _, err := p.ValidateStore(store); err != nil {
		return nil, fmt.Errorf("invalid store: %w", err)
	}
	policy, err := common.NewRetryPolicy(store.GetSpec().RetrySettings)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	spec, err := getSpec(store)
	if err != nil {
		return nil, err
	}
	user, err := common.ResolveCredentials(ctx, spec, store.GetKind(), namespace, kube)
	if err != nil {
		return nil, err
	}
	caBundle, err := common.FetchCABundle(ctx, spec, store.GetKind(), namespace, kube)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	api, err := p.secretsClient(clientKey{user: user, caBundle: string(caBundle), policy: policy})
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	return newClient(api), nil
}

// secretsClient returns the cached SDK client of the key or builds it.
func (p *Provider) secretsClient(key clientKey) (secretsAPI, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if cached, ok := p.clients.Get(key); ok {
		return cached.api, nil
	}
	httpClient, err := common.NewHTTPClient([]byte(key.caBundle))
	if err != nil {
		return nil, err
	}
	api, err := p.newAPI(key.user, key.policy, httpClient)
	if err != nil {
		return nil, err
	}
	p.clients.Add(key, sdkClient{api: api, httpClient: httpClient})
	return api, nil
}

func getSpec(store esv1.GenericStore) (*esv1.SelectelProvider, error) {
	if store == nil {
		return nil, fmt.Errorf(errSelectelProvider, errors.New("store is nil"))
	}
	spec := store.GetSpec()
	if spec == nil || spec.Provider == nil || spec.Provider.Selectel == nil {
		return nil, fmt.Errorf(errSelectelProvider, errors.New("provider selectel is nil"))
	}
	return spec.Provider.Selectel, nil
}

func newSDKClient(
	user secretsmanager.ServiceUserCredentials, policy secretsmanager.RetryPolicy, httpClient *http.Client,
) (secretsAPI, error) {
	sdk, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: &user}),
		secretsmanager.WithCustomHTTPClient(httpClient),
		secretsmanager.WithRetryPolicy(policy),
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create Secrets Manager client: %w", err)
	}
	return sdk.Secrets, nil
}
