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
	"github.com/external-secrets/external-secrets/runtime/cache"
)

const (
	// defaultAuthURL is the Keystone endpoint the provider falls back to for an empty authURL.
	defaultAuthURL  = "https://cloud.api.selcloud.ru/identity/v3"
	credsSecretName = "selectel-creds"
	callTimeout     = time.Minute
)

type secretStoreProvider struct {
	api secrets.Service
	cfg *config
}

func (p *secretStoreProvider) init(cfg *config) {
	p.cfg = cfg
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()

	// The provider is read-only, so the test data is written with the SDK directly,
	// authorized with the same Keystone token source as the provider. The e2e setup is not a store,
	// so it caches its client and token under a key of its own.
	setup := common.StoreRef{Key: cache.Key{Name: "e2e-setup", Kind: "selectel-e2e"}}
	httpClient, err := common.NewHTTPClient(setup, nil)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
	token, err := common.Tokens().Token(ctx, setup, common.Credentials{
		AuthURL:   authURL(cfg),
		AccountID: cfg.accountID,
		ProjectID: cfg.projectID,
		Username:  cfg.username,
		Password:  cfg.password,
	}, httpClient)
	gomega.Expect(err).ToNot(gomega.HaveOccurred(), "cannot get a Keystone token with SELECTEL_* credentials")

	opts := []secretsmanager.ClientOption{
		secretsmanager.WithAuthOpts(&secretsmanager.AuthOpts{KeystoneToken: token}),
		secretsmanager.WithCustomHTTPClient(httpClient),
	}
	if cfg.apiURL != "" {
		opts = append(opts, secretsmanager.WithCustomURLSecrets(cfg.apiURL))
	}
	sdk, err := secretsmanager.New(opts...)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
	p.api = *sdk.Secrets
}

// authURL returns the Keystone endpoint; empty means the default of the provider.
func authURL(cfg *config) string {
	if cfg.authURL != "" {
		return cfg.authURL
	}
	return defaultAuthURL
}

// cleanup prevents accumulation of secrets after aborted runs: it removes test secrets
// older than staleAge only, so secrets of parallel processes are not touched.
func (p *secretStoreProvider) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	var list secrets.Secrets
	err := retryAPI(ctx, ginkgo.GinkgoWriter, defaultRetryPolicy, "list secrets", "-", func(ctx context.Context) error {
		var err error
		list, err = p.api.List(ctx)
		return err
	})
	gomega.Expect(err).ToNot(gomega.HaveOccurred(), "cannot list secrets")
	now := time.Now()
	for _, key := range list.Keys {
		if isStale(key.Name, key.Metadata.CreatedAt, now) {
			p.DeleteSecret(key.Name)
		}
	}
}

func (p *secretStoreProvider) CreateSecret(key string, val framework.SecretEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	attempts := 0
	err := retryAPI(ctx, ginkgo.GinkgoWriter, defaultRetryPolicy, "create secret", key, func(ctx context.Context) error {
		attempts++
		err := p.api.Create(ctx, secrets.UserSecret{Key: key, Value: val.Value})
		// A 5xx may be returned after the secret was stored: the repeated create then conflicts.
		if attempts > 1 && errors.Is(err, secretsmanagererrors.ErrConflictStatusText) {
			return nil
		}
		return err
	})
	gomega.Expect(err).ToNot(gomega.HaveOccurred(), "cannot create secret %q", key)
}

// CreateVersion adds a new current version to an existing secret.
func (p *secretStoreProvider) CreateVersion(key, value string) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := retryAPI(ctx, ginkgo.GinkgoWriter, defaultRetryPolicy, "create version", key, func(ctx context.Context) error {
		_, err := p.api.CreateVersion(ctx, key, value, true)
		return err
	})
	gomega.Expect(err).ToNot(gomega.HaveOccurred(), "cannot create version of secret %q", key)
}

func (p *secretStoreProvider) DeleteSecret(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := retryAPI(ctx, ginkgo.GinkgoWriter, defaultRetryPolicy, "delete secret", key, func(ctx context.Context) error {
		err := p.api.Delete(ctx, key)
		// NOT_FOUND also covers a repeat after a 5xx that had deleted the secret.
		if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) {
			return nil
		}
		return err
	})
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
		APIURL:    cfg.apiURL,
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
		APIURL:    cfg.apiURL,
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
