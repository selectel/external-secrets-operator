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

	"github.com/selectel/secretsmanager-go"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

const errSelectelProvider = "selectel provider: %w"

var _ esv1.Provider = &Provider{}

// newSecretsAPI builds the Secrets Manager SDK client for a Keystone token.
type newSecretsAPI func(token, apiURL string, httpClient *http.Client) (secretsAPI, error)

// Provider implements the Selectel Secrets Manager provider.
type Provider struct {
	tokens    common.TokenSource
	newAPI    newSecretsAPI
	newHTTPFn func(store common.StoreRef, caBundle []byte) (*http.Client, error)
}

// NewProvider constructs a new Selectel provider.
func NewProvider() esv1.Provider {
	return &Provider{tokens: common.Tokens(), newAPI: newSDKClient, newHTTPFn: common.NewHTTPClient}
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
	if _, err := common.NewRetrier(store.GetSpec().RetrySettings); err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	return nil, nil
}

// NewClient creates a new Selectel Secrets Manager client.
func (p *Provider) NewClient(
	ctx context.Context, store esv1.GenericStore, kube client.Client, namespace string,
) (esv1.SecretsClient, error) {
	// The admission webhook may be disabled or the store may predate it, so the spec is checked here
	// as well: an invalid store fails with the validation message, not with a later lookup error.
	if _, err := p.ValidateStore(store); err != nil {
		return nil, fmt.Errorf("invalid store: %w", err)
	}
	retrier, err := common.NewRetrier(store.GetSpec().RetrySettings)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	spec, err := getSpec(store)
	if err != nil {
		return nil, err
	}
	creds, err := common.ResolveCredentials(ctx, spec, store.GetKind(), namespace, kube)
	if err != nil {
		return nil, err
	}
	ref := common.NewStoreRef(store)
	caBundle, err := common.FetchCABundle(ctx, spec, store.GetKind(), namespace, kube)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	httpClient, err := p.newHTTPFn(ref, caBundle)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	var token string
	err = retrier.Do(ctx, common.CallIssueToken, func() error {
		var tokenErr error
		token, tokenErr = p.tokens.Token(ctx, ref, creds, httpClient)
		return tokenErr
	})
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	api, err := p.newAPI(token, spec.APIURL, httpClient)
	if err != nil {
		return nil, fmt.Errorf(errSelectelProvider, err)
	}
	return &Client{api: api, retrier: retrier, onUnauthorized: func() { p.tokens.Invalidate(ref, token) }}, nil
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

func newSDKClient(token, apiURL string, httpClient *http.Client) (secretsAPI, error) {
	opts := []secretsmanager.ClientOption{
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: token}),
		secretsmanager.WithCustomHTTPClient(httpClient),
	}
	if apiURL != "" {
		opts = append(opts, secretsmanager.WithCustomURLSecrets(apiURL))
	}
	sdk, err := secretsmanager.New(opts...)
	if err != nil {
		return nil, fmt.Errorf("failed to create Secrets Manager client: %w", err)
	}
	return sdk.Secrets, nil
}
