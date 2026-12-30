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

package selectel

import (
	"context"
	"errors"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	corev1 "k8s.io/api/core/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/external-secrets/external-secrets-e2e/framework"
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
)

const (
	credsSecretName = "selectel-creds"
	callTimeout     = time.Minute
)

// setupRetryPolicy rides out transient failures of the calls that prepare the test data. The SDK
// does not repeat a POST on a server error, as it may have been applied.
var setupRetryPolicy = secretsmanager.RetryPolicy{MaxRetries: 4, Interval: time.Second}

type secretStoreProvider struct {
	api *secrets.Service
	cfg *config
}

// newFromEnv configures the provider with the SELECTEL_* environment variables. They are checked only
// before a spec: the test tree is also built when the suite is not selected and they are not set.
func newFromEnv(f *framework.Framework) *secretStoreProvider {
	cfg, cfgErr := loadConfigFromEnv()
	p := &secretStoreProvider{cfg: cfg}

	ginkgo.BeforeEach(func() {
		gomega.Expect(cfgErr).ToNot(gomega.HaveOccurred())
		// One client per process, so that its token is shared between the specs.
		if p.api == nil {
			p.api = newSecretsAPI(cfg)
		}
		createResources(ginkgo.GinkgoT().Context(), f, cfg)
	})
	return p
}

// newSecretsAPI returns the SDK client that writes the test data: the provider is read-only.
func newSecretsAPI(cfg *config) *secrets.Service {
	httpClient, err := common.NewHTTPClient(nil)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())

	sdk, err := secretsmanager.New(
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{ServiceUserCredentials: &secretsmanager.ServiceUserCredentials{
			AccountID: cfg.accountID,
			ProjectID: cfg.projectID,
			Username:  cfg.username,
			Password:  cfg.password,
		}}),
		secretsmanager.WithAuthURL(cfg.authURL),
		secretsmanager.WithCustomHTTPClient(httpClient),
		secretsmanager.WithRetryPolicy(setupRetryPolicy),
	)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
	return sdk.Secrets
}

func (p *secretStoreProvider) CreateSecret(key string, val framework.SecretEntry) {
	attempts := 0
	eventuallyWritten(func(ctx context.Context) error {
		attempts++
		err := p.api.Create(ctx, secrets.UserSecret{Key: key, Value: val.Value})
		// The failed attempt before this one may have stored the secret.
		if attempts > 1 && errors.Is(err, secretsmanagererrors.ErrConflictStatusText) {
			return nil
		}
		return err
	}, "cannot create secret %q", key)
}

// CreateVersion adds a new current version to an existing secret.
func (p *secretStoreProvider) CreateVersion(key, value string) {
	eventuallyWritten(func(ctx context.Context) error {
		_, err := p.api.CreateVersion(ctx, key, value, true)
		return err
	}, "cannot create version of secret %q", key)
}

// eventuallyWritten repeats a write that failed with a server error. The API answers some of them with
// a 5xx, and the SDK does not repeat a POST because it may apply the change twice, which is harmless here.
func eventuallyWritten(write func(ctx context.Context) error, description ...any) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	gomega.Eventually(ctx, func(ctx context.Context) error {
		err := write(ctx)
		if err != nil && !errors.Is(err, secretsmanagererrors.ErrInternalErrorStatusText) {
			return gomega.StopTrying("the error is final").Wrap(err)
		}
		return err
	}).WithPolling(time.Second).Should(gomega.Succeed(), description...)
}

func (p *secretStoreProvider) DeleteSecret(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := p.api.Delete(ctx, key)
	// NOT_FOUND also covers a repeated DELETE whose first response was lost.
	// A 404 that is not an answer of the API leaves the secret in the project.
	if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) &&
		!errors.Is(err, secretsmanagererrors.ErrUnexpectedResponse) {
		return
	}
	gomega.Expect(err).ToNot(gomega.HaveOccurred(), "cannot delete secret %q", key)
}

func createResources(ctx context.Context, f *framework.Framework, cfg *config) {
	credsSecret := corev1.Secret{
		Name: credsSecretName, Namespace: f.Namespace.Name,
		StringData: map[string]string{
			"username": cfg.username,
			"password": cfg.password,
		},
	}
	gomega.Expect(f.CRClient.Create(ctx, &credsSecret)).To(gomega.Succeed())

	spec := &esv1.SelectelProvider{
		AuthURL:   cfg.authURL,
		ProjectID: cfg.projectID,
		AccountID: cfg.accountID,
		Auth:      credsAuth(),
	}
	secretStore := esv1.SecretStore{
		Name: f.Namespace.Name, Namespace: f.Namespace.Name,
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: spec}},
	}
	gomega.Expect(f.CRClient.Create(ctx, &secretStore)).To(gomega.Succeed())

	// A ClusterSecretStore reads the credentials from the namespace named explicitly.
	clusterSpec := spec.DeepCopy()
	namespace := f.Namespace.Name
	clusterSpec.Auth.SecretRef.Username.Namespace = &namespace
	clusterSpec.Auth.SecretRef.Password.Namespace = &namespace
	clusterSecretStore := esv1.ClusterSecretStore{
		Name: clusterStoreName(f),
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: clusterSpec}},
	}
	gomega.Expect(f.CRClient.Create(ctx, &clusterSecretStore)).To(gomega.Succeed())
	// The cluster-scoped store outlives the test namespace, so it is removed explicitly.
	ginkgo.DeferCleanup(func(ctx context.Context) {
		gomega.Expect(client.IgnoreNotFound(f.CRClient.Delete(ctx, &clusterSecretStore))).To(gomega.Succeed())
	})
}

// createInvalidPasswordStore creates a store whose credentials Secret holds a wrong password.
func createInvalidPasswordStore(ctx context.Context, f *framework.Framework, cfg *config, name string) {
	credsSecret := corev1.Secret{
		Name: name, Namespace: f.Namespace.Name,
		StringData: map[string]string{
			"username": cfg.username,
			"password": cfg.password + "-invalid",
		},
	}
	gomega.Expect(f.CRClient.Create(ctx, &credsSecret)).To(gomega.Succeed())

	spec := &esv1.SelectelProvider{
		AuthURL:   cfg.authURL,
		ProjectID: cfg.projectID,
		AccountID: cfg.accountID,
		Auth: esv1.SelectelAuth{SecretRef: esv1.SelectelAuthSecretRef{
			Username: esmeta.SecretKeySelector{Name: name, Key: "username"},
			Password: esmeta.SecretKeySelector{Name: name, Key: "password"},
		}},
	}
	secretStore := esv1.SecretStore{
		Name: name, Namespace: f.Namespace.Name,
		Spec: esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: spec}},
	}
	gomega.Expect(f.CRClient.Create(ctx, &secretStore)).To(gomega.Succeed())
}

func credsAuth() esv1.SelectelAuth {
	return esv1.SelectelAuth{SecretRef: esv1.SelectelAuthSecretRef{
		Username: esmeta.SecretKeySelector{Name: credsSecretName, Key: "username"},
		Password: esmeta.SecretKeySelector{Name: credsSecretName, Key: "password"},
	}}
}

func clusterStoreName(f *framework.Framework) string {
	return "cluster-" + f.Namespace.Name
}
