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
	"fmt"
	"sync"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/wait"

	"github.com/external-secrets/external-secrets-e2e/framework"
	"github.com/external-secrets/external-secrets-e2e/suites/provider/cases/common"
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

var cleanupOnce sync.Once

// The provider is read-only: PushSecret cases are not run. It finds secrets by name only, so the
// find cases by tags and by path are not run either.
var _ = ginkgo.Describe("[selectel]", ginkgo.Label("selectel"), func() {
	f := framework.New("eso-selectel")

	// Initialization is deferred so that assertions work.
	provider := &secretStoreProvider{}

	ginkgo.BeforeEach(func() {
		cfg, err := loadConfigFromEnv()
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		provider.init(cfg)
		cleanupOnce.Do(provider.cleanup)
		createResources(ginkgo.GinkgoT().Context(), f, cfg)
	})

	ginkgo.DescribeTable("sync secrets", framework.TableFuncWithExternalSecret(f, provider),
		ginkgo.Entry(common.SimpleDataSync(f)),
		ginkgo.Entry(common.SyncWithoutTargetName(f)),
		ginkgo.Entry(common.JSONDataWithProperty(f)),
		ginkgo.Entry(common.JSONDataWithoutTargetName(f)),
		ginkgo.Entry(common.JSONDataWithTemplate(f)),
		ginkgo.Entry(common.JSONDataWithTemplateFromLiteral(f)),
		ginkgo.Entry(common.TemplateFromConfigmaps(f)),
		ginkgo.Entry(common.JSONDataFromSync(f)),
		ginkgo.Entry(common.JSONDataFromExtractProperty(f)),
		ginkgo.Entry(common.JSONDataFromRewrite(f)),
		ginkgo.Entry(common.NestedJSONWithGJSON(f)),
		ginkgo.Entry(common.FindByName(f)),
		ginkgo.Entry(common.FindByNameAndRewrite(f)),
		ginkgo.Entry(common.DockerJSONConfig(f)),
		ginkgo.Entry(common.DataPropertyDockerconfigJSON(f)),
		ginkgo.Entry(common.SSHKeySync(f)),
		ginkgo.Entry(common.SSHKeySyncDataProperty(f)),
		ginkgo.Entry(common.DeletionPolicyDelete(f)),
		ginkgo.Entry(common.DecodingPolicySync(f)),
		ginkgo.Entry(common.StatusNotUpdatedAfterSuccessfulSync(f)),
		ginkgo.Entry(syncWithClusterSecretStore(f)),
		ginkgo.Entry(syncSecretVersions(f)),
		ginkgo.Entry(invalidPasswordStore(f, provider)),
	)
})

// syncWithClusterSecretStore checks that a ClusterSecretStore resolves the credentials from the
// namespace named in the auth references.
func syncWithClusterSecretStore(f *framework.Framework) (string, func(*framework.TestCase)) {
	return "[selectel] should sync a secret through a ClusterSecretStore", func(tc *framework.TestCase) {
		secretKey := fmt.Sprintf("%s-%s", f.Namespace.Name, "cluster")
		secretValue := "cluster-value"
		tc.Secrets = map[string]framework.SecretEntry{
			secretKey: {Value: secretValue},
		}
		tc.ExpectedSecret = &v1.Secret{
			Type: v1.SecretTypeOpaque,
			Data: map[string][]byte{secretKey: []byte(secretValue)},
		}
		tc.ExternalSecret.Spec.SecretStoreRef = esv1.SecretStoreRef{
			Name: clusterStoreName(f),
			Kind: esv1.ClusterSecretStoreKind,
		}
		tc.ExternalSecret.Spec.Data = []esv1.ExternalSecretData{
			{
				SecretKey: secretKey,
				RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: secretKey},
			},
		}
	}
}

// syncSecretVersions checks remoteRef.version: a pinned number keeps its value while "latest"
// follows the version created after the first sync.
func syncSecretVersions(f *framework.Framework) (string, func(*framework.TestCase)) {
	return "[selectel] should sync a pinned version by number and the latest one", func(tc *framework.TestCase) {
		secretKey := fmt.Sprintf("%s-%s", f.Namespace.Name, "versions")
		const (
			firstValue  = "first-value"
			secondValue = "second-value"
			pinnedKey   = "pinned"
			latestKey   = "latest"
		)
		tc.Secrets = map[string]framework.SecretEntry{
			secretKey: {Value: firstValue},
		}
		tc.ExpectedSecret = &v1.Secret{
			Type: v1.SecretTypeOpaque,
			Data: map[string][]byte{
				pinnedKey: []byte(firstValue),
				latestKey: []byte(firstValue),
			},
		}
		tc.ExternalSecret.Spec.Data = []esv1.ExternalSecretData{
			{
				SecretKey: pinnedKey,
				RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: secretKey, Version: "1"},
			},
			{
				SecretKey: latestKey,
				RemoteRef: esv1.ExternalSecretDataRemoteRef{Key: secretKey, Version: "latest"},
			},
		}
		tc.AfterSync = func(prov framework.SecretStoreProvider, _ *v1.Secret) {
			prov.(*secretStoreProvider).CreateVersion(secretKey, secondValue)

			_, err := tc.Framework.WaitForSecretValue(f.Namespace.Name, framework.TargetSecretName, &v1.Secret{
				Type: v1.SecretTypeOpaque,
				Data: map[string][]byte{
					pinnedKey: []byte(firstValue),
					latestKey: []byte(secondValue),
				},
			})
			gomega.Expect(err).ToNot(gomega.HaveOccurred())
		}
	}
}

// invalidPasswordStore checks that a store whose service user password is wrong is not Ready.
func invalidPasswordStore(f *framework.Framework, prov *secretStoreProvider) (string, func(*framework.TestCase)) {
	return "[selectel] should not make a store with a wrong password ready", func(tc *framework.TestCase) {
		const storeSuffix = "-invalid-password"
		tc.ExternalSecret = nil
		tc.ExpectedSecret = nil

		ctx := ginkgo.GinkgoT().Context()
		createInvalidPasswordStore(ctx, f, prov.cfg, f.Namespace.Name+storeSuffix)

		err := wait.PollUntilContextTimeout(ctx, time.Second*5, time.Minute, true, func(ctx context.Context) (bool, error) {
			var store esv1.SecretStore
			err := tc.Framework.CRClient.Get(ctx, types.NamespacedName{
				Namespace: f.Namespace.Name,
				Name:      f.Namespace.Name + storeSuffix,
			}, &store)
			if apierrors.IsNotFound(err) {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			for _, condition := range store.Status.Conditions {
				if condition.Type != esv1.SecretStoreReady {
					continue
				}
				gomega.Expect(string(condition.Status)).To(gomega.Equal("False"))
				gomega.Expect(condition.Reason).To(gomega.Equal(esv1.ReasonInvalidProviderConfig))
				return true, nil
			}
			return false, nil
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	}
}
