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
	"errors"
	"fmt"
	"net/url"

	"sigs.k8s.io/controller-runtime/pkg/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
)

const (
	defaultAuthURL = "https://cloud.api.selcloud.ru/identity/v3"

	errSelectelProvider = "selectel provider: %w"
)

// ValidateSpec validates the settings every Selectel store shares: project, account, CA, URLs
// and the references to the credentials secret.
func ValidateSpec(store esv1.GenericStore, spec *esv1.SelectelProvider) error {
	if spec.ProjectID == "" {
		return fmt.Errorf(errSelectelProvider, errors.New("projectID is required"))
	}
	if spec.AccountID == "" {
		return fmt.Errorf(errSelectelProvider, errors.New("accountID is required"))
	}
	if err := validateCAProvider(store, spec); err != nil {
		return err
	}
	for field, value := range map[string]string{"authURL": spec.AuthURL, "apiURL": spec.APIURL} {
		if err := validateURL(field, value); err != nil {
			return err
		}
	}
	for field, ref := range map[string]esmeta.SecretKeySelector{
		"username": spec.Auth.SecretRef.Username,
		"password": spec.Auth.SecretRef.Password,
	} {
		if ref.Name == "" || ref.Key == "" {
			return fmt.Errorf(errSelectelProvider, fmt.Errorf("auth.secretRef.%s name and key are required", field))
		}
		if err := esutils.ValidateSecretSelector(store, ref); err != nil {
			return fmt.Errorf(errSelectelProvider, fmt.Errorf("auth.secretRef.%s: %w", field, err))
		}
	}
	return nil
}

func validateCAProvider(store esv1.GenericStore, spec *esv1.SelectelProvider) error {
	if spec.CAProvider == nil {
		return nil
	}
	switch store.GetKind() {
	case esv1.ClusterSecretStoreKind:
		if spec.CAProvider.Namespace == nil {
			return fmt.Errorf(errSelectelProvider, errors.New("caProvider.namespace is required for ClusterSecretStore"))
		}
	case esv1.SecretStoreKind:
		if spec.CAProvider.Namespace != nil {
			return fmt.Errorf(errSelectelProvider, errors.New("caProvider.namespace must be empty with SecretStore"))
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
		return fmt.Errorf(errSelectelProvider, fmt.Errorf("%s must be an absolute http(s) URL", field))
	}
	return nil
}

// ResolveCredentials reads the username and password from the secrets referenced by spec.
// An empty authURL falls back to the default Selectel Keystone.
func ResolveCredentials(
	ctx context.Context, spec *esv1.SelectelProvider, storeKind, namespace string, kube client.Client,
) (Credentials, error) {
	username, err := resolvers.SecretKeyRef(ctx, kube, storeKind, namespace, &spec.Auth.SecretRef.Username)
	if err != nil {
		return Credentials{}, fmt.Errorf(errSelectelProvider, fmt.Errorf("failed to read username: %w", err))
	}
	password, err := resolvers.SecretKeyRef(ctx, kube, storeKind, namespace, &spec.Auth.SecretRef.Password)
	if err != nil {
		return Credentials{}, fmt.Errorf(errSelectelProvider, fmt.Errorf("failed to read password: %w", err))
	}
	if username == "" || password == "" {
		return Credentials{}, fmt.Errorf(errSelectelProvider, errors.New("username and password must not be empty"))
	}
	authURL := spec.AuthURL
	if authURL == "" {
		authURL = defaultAuthURL
	}
	return Credentials{
		AuthURL:   authURL,
		AccountID: spec.AccountID,
		ProjectID: spec.ProjectID,
		Username:  username,
		Password:  password,
	}, nil
}
