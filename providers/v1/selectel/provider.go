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

// Package selectel implements the Selectel Secrets Manager provider.
package selectel

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/selectel/secretsmanager-go"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
)

const (
	// httpTimeout bounds every Keystone and Secrets Manager call, so an unresponsive endpoint
	// cannot hang the reconcile worker.
	httpTimeout = 5 * time.Second

	defaultAuthURL = "https://cloud.api.selcloud.ru/identity/v3"

	errMissingField = "selectel provider: %w"
)

var _ esv1.Provider = &Provider{}

// newSecretsAPI builds the Secrets Manager SDK client for a Keystone token.
type newSecretsAPI func(token, apiURL string, httpClient *http.Client) (secretsAPI, error)

// Provider implements the Selectel Secrets Manager provider.
type Provider struct {
	tokens    tokenSource
	newAPI    newSecretsAPI
	newHTTPFn func(caBundle []byte) (*http.Client, error)
}

// sharedTokens is shared by all clients so that a token is reused across reconciliations.
var sharedTokens = newKeystoneTokenCache()

// NewProvider constructs a new Selectel provider.
func NewProvider() esv1.Provider {
	return &Provider{tokens: sharedTokens, newAPI: newSDKClient, newHTTPFn: newHTTPClient}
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

// Capabilities returns the capabilities of the Selectel provider.
func (p *Provider) Capabilities() esv1.SecretStoreCapabilities {
	return esv1.SecretStoreReadOnly
}

// ValidateStore validates the Selectel store configuration.
func (p *Provider) ValidateStore(store esv1.GenericStore) (admission.Warnings, error) {
	spec, err := getSpec(store)
	if err != nil {
		return nil, err
	}
	if spec.ProjectID == "" {
		return nil, fmt.Errorf(errMissingField, errors.New("projectID is required"))
	}
	if spec.AccountID == "" {
		return nil, fmt.Errorf(errMissingField, errors.New("accountID is required"))
	}
	if err := validateCAProvider(store, spec); err != nil {
		return nil, err
	}
	for field, value := range map[string]string{"authURL": spec.AuthURL, "apiURL": spec.APIURL} {
		if err := validateURL(field, value); err != nil {
			return nil, err
		}
	}
	for field, ref := range map[string]esmeta.SecretKeySelector{
		"username": spec.Auth.SecretRef.Username,
		"password": spec.Auth.SecretRef.Password,
	} {
		if ref.Name == "" || ref.Key == "" {
			return nil, fmt.Errorf(errMissingField, fmt.Errorf("auth.secretRef.%s name and key are required", field))
		}
		if err := esutils.ValidateSecretSelector(store, ref); err != nil {
			return nil, fmt.Errorf(errMissingField, fmt.Errorf("auth.secretRef.%s: %w", field, err))
		}
	}
	return nil, nil
}

func validateCAProvider(store esv1.GenericStore, spec *esv1.SelectelProvider) error {
	if spec.CAProvider == nil {
		return nil
	}
	switch store.GetKind() {
	case esv1.ClusterSecretStoreKind:
		if spec.CAProvider.Namespace == nil {
			return fmt.Errorf(errMissingField, errors.New("caProvider.namespace is required for ClusterSecretStore"))
		}
	case esv1.SecretStoreKind:
		if spec.CAProvider.Namespace != nil {
			return fmt.Errorf(errMissingField, errors.New("caProvider.namespace must be empty with SecretStore"))
		}
	}
	return nil
}

func validateURL(field, value string) error {
	if value == "" {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return fmt.Errorf(errMissingField, fmt.Errorf("%s must be an absolute http(s) URL", field))
	}
	return nil
}

// NewClient creates a new Selectel Secrets Manager client.
func (p *Provider) NewClient(
	ctx context.Context, store esv1.GenericStore, kube client.Client, namespace string,
) (esv1.SecretsClient, error) {
	spec, err := getSpec(store)
	if err != nil {
		return nil, err
	}
	username, err := resolvers.SecretKeyRef(ctx, kube, store.GetKind(), namespace, &spec.Auth.SecretRef.Username)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, fmt.Errorf("failed to read username: %w", err))
	}
	password, err := resolvers.SecretKeyRef(ctx, kube, store.GetKind(), namespace, &spec.Auth.SecretRef.Password)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, fmt.Errorf("failed to read password: %w", err))
	}
	if username == "" || password == "" {
		return nil, fmt.Errorf(errMissingField, errors.New("username and password must not be empty"))
	}

	authURL := spec.AuthURL
	if authURL == "" {
		authURL = defaultAuthURL
	}
	creds := credentials{
		authURL:   authURL,
		accountID: spec.AccountID,
		projectID: spec.ProjectID,
		username:  username,
		password:  password,
	}
	caBundle, err := fetchCABundle(ctx, spec, store.GetKind(), namespace, kube)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, err)
	}
	httpClient, err := p.newHTTPFn(caBundle)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, err)
	}
	token, err := p.tokens.Token(ctx, creds, httpClient)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, err)
	}
	api, err := p.newAPI(token, spec.APIURL, httpClient)
	if err != nil {
		return nil, fmt.Errorf(errMissingField, err)
	}
	return &Client{api: api, onUnauthorized: func() { p.tokens.Invalidate(creds, token) }}, nil
}

func getSpec(store esv1.GenericStore) (*esv1.SelectelProvider, error) {
	if store == nil {
		return nil, fmt.Errorf(errMissingField, errors.New("store is nil"))
	}
	spec := store.GetSpec()
	if spec == nil || spec.Provider == nil || spec.Provider.Selectel == nil {
		return nil, fmt.Errorf(errMissingField, errors.New("provider selectel is nil"))
	}
	return spec.Provider.Selectel, nil
}

// fetchCABundle returns the PEM bundle from caBundle or caProvider, nil if none is set.
func fetchCABundle(
	ctx context.Context, spec *esv1.SelectelProvider, storeKind, namespace string, kube client.Client,
) ([]byte, error) {
	if len(spec.CABundle) == 0 && spec.CAProvider == nil {
		return nil, nil
	}
	ca, err := esutils.FetchCACertFromSource(ctx, esutils.CreateCertOpts{
		CABundle:   spec.CABundle,
		CAProvider: spec.CAProvider,
		StoreKind:  storeKind,
		Namespace:  namespace,
		Client:     kube,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read ca bundle: %w", err)
	}
	return ca, nil
}

// newHTTPClient builds the HTTP client for Keystone and Secrets Manager calls. A non-empty
// caBundle replaces the system roots.
func newHTTPClient(caBundle []byte) (*http.Client, error) {
	transport, err := esutils.CloneDefaultHTTPTransport()
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP transport: %w", err)
	}
	if len(caBundle) > 0 {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caBundle) {
			return nil, errors.New("failed to append ca bundle")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Transport: transport, Timeout: httpTimeout}, nil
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
