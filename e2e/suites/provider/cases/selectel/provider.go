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
	"strings"
	"time"

	"github.com/external-secrets/external-secrets-e2e/framework"
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
	"github.com/external-secrets/external-secrets/providers/v1/selectel/common"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	"github.com/selectel/secretsmanager-go"
	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	"github.com/selectel/secretsmanager-go/service/secrets"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// namePrefix is the prefix of the test namespaces (framework.New("eso-selectel")), which the
// remote secret names start with. Secrets with this prefix are removed on startup.
const namePrefix = "eso-selectel-"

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

	httpClient, err := common.NewHTTPClient(nil)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
	// The provider is read-only, so the test data is written with the SDK directly,
	// authorized with the same Keystone token source as the provider.
	token, err := common.Tokens().Token(ctx, common.Credentials{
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

// cleanup prevents accumulation of secrets after aborted runs.
func (p *secretStoreProvider) cleanup() {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	list, err := p.api.List(ctx)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
	for _, key := range list.Keys {
		if strings.HasPrefix(key.Name, namePrefix) {
			p.DeleteSecret(key.Name)
		}
	}
}

func (p *secretStoreProvider) CreateSecret(key string, val framework.SecretEntry) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := p.api.Create(ctx, secrets.UserSecret{Key: key, Value: val.Value})
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
}

// CreateVersion adds a new current version to an existing secret.
func (p *secretStoreProvider) CreateVersion(key, value string) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	_, err := p.api.CreateVersion(ctx, key, value, true)
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
}

func (p *secretStoreProvider) DeleteSecret(key string) {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	err := p.api.Delete(ctx, key)
	if errors.Is(err, secretsmanagererrors.ErrNotFoundStatusText) {
		return
	}
	gomega.Expect(err).ToNot(gomega.HaveOccurred())
}

func createResources(ctx context.Context, f *framework.Framework, cfg *config) {
	credsSecret := corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: credsSecretName, Namespace: f.Namespace.Name},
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
		ObjectMeta: metav1.ObjectMeta{Name: f.Namespace.Name, Namespace: f.Namespace.Name},
		Spec:       esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: spec}},
	}
	gomega.Expect(f.CRClient.Create(ctx, &secretStore)).To(gomega.Succeed())

	// A ClusterSecretStore reads the credentials from the namespace named explicitly.
	clusterSpec := spec.DeepCopy()
	namespace := f.Namespace.Name
	clusterSpec.Auth.SecretRef.Username.Namespace = &namespace
	clusterSpec.Auth.SecretRef.Password.Namespace = &namespace
	clusterSecretStore := esv1.ClusterSecretStore{
		ObjectMeta: metav1.ObjectMeta{Name: clusterStoreName(f)},
		Spec:       esv1.SecretStoreSpec{Provider: &esv1.SecretStoreProvider{Selectel: clusterSpec}},
	}
	gomega.Expect(f.CRClient.Create(ctx, &clusterSecretStore)).To(gomega.Succeed())
	// The cluster-scoped store outlives the test namespace, so it is removed explicitly.
	ginkgo.DeferCleanup(func(ctx context.Context) {
		gomega.Expect(client.IgnoreNotFound(f.CRClient.Delete(ctx, &clusterSecretStore))).To(gomega.Succeed())
	})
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
