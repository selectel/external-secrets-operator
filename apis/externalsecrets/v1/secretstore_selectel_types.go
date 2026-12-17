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

package v1

import (
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

// SelectelProvider configures a store to sync secrets using the Selectel Secrets Manager provider.
type SelectelProvider struct {
	// AuthURL is the Keystone endpoint used to obtain a token.
	// Defaults to https://cloud.api.selcloud.ru/identity/v3.
	// +optional
	AuthURL string `json:"authURL,omitempty"`

	// APIURL is the Selectel Secrets Manager endpoint.
	// Defaults to https://cloud.api.selcloud.ru/secrets-manager/.
	// +optional
	APIURL string `json:"apiURL,omitempty"`

	// ProjectID is the project the token is scoped to.
	// +kubebuilder:validation:MinLength=1
	ProjectID string `json:"projectID"`

	// AccountID is the Selectel account ID, used as the domain name of the service user.
	// +kubebuilder:validation:MinLength=1
	AccountID string `json:"accountID"`

	// Auth contains the references to the service user credentials.
	Auth SelectelAuth `json:"auth"`

	// PEM encoded CA bundle used to validate the TLS certificates of authURL and apiURL.
	// If not set the system root certificates are used to validate the TLS connection.
	// +optional
	CABundle []byte `json:"caBundle,omitempty"`

	// The provider for the CA bundle to use to validate the TLS certificates of authURL and apiURL.
	// +optional
	CAProvider *CAProvider `json:"caProvider,omitempty"`
}

// SelectelAuth contains the authentication settings for Selectel.
type SelectelAuth struct {
	// SecretRef holds references to the Secrets with the service user credentials.
	SecretRef SelectelAuthSecretRef `json:"secretRef"`
}

// SelectelAuthSecretRef holds secret references for Selectel service user credentials.
type SelectelAuthSecretRef struct {
	// Username is a reference to the Secret key with the service user name.
	Username esmeta.SecretKeySelector `json:"username"`

	// Password is a reference to the Secret key with the service user password.
	Password esmeta.SecretKeySelector `json:"password"`
}
