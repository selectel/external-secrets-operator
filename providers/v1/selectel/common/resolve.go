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

// Package common holds the code shared by the Selectel providers: store validation, credentials,
// retry settings and the HTTP client.
package common

import (
	"context"
	"errors"
	"fmt"

	"github.com/selectel/secretsmanager-go"
	"sigs.k8s.io/controller-runtime/pkg/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils/resolvers"
)

// ResolveCredentials reads the username and password from the secrets referenced by spec and returns
// the service user credentials for the SDK. An empty authURL is passed as is: the SDK knows the
// default Selectel Keystone.
func ResolveCredentials(
	ctx context.Context, spec *esv1.SelectelProvider, storeKind, namespace string, kube client.Client,
) (secretsmanager.ServiceUserCredentials, error) {
	var none secretsmanager.ServiceUserCredentials
	username, err := resolvers.SecretKeyRef(ctx, kube, storeKind, namespace, &spec.Auth.SecretRef.Username)
	if err != nil {
		return none, fmt.Errorf(errSelectelProvider, fmt.Errorf("failed to read username: %w", err))
	}
	password, err := resolvers.SecretKeyRef(ctx, kube, storeKind, namespace, &spec.Auth.SecretRef.Password)
	if err != nil {
		return none, fmt.Errorf(errSelectelProvider, fmt.Errorf("failed to read password: %w", err))
	}
	if username == "" || password == "" {
		return none, fmt.Errorf(errSelectelProvider, errors.New("username and password must not be empty"))
	}
	return secretsmanager.ServiceUserCredentials{
		AuthURL:   spec.AuthURL,
		AccountID: spec.AccountID,
		ProjectID: spec.ProjectID,
		Username:  username,
		Password:  password,
	}, nil
}
