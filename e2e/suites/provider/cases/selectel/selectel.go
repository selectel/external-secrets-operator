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
	"fmt"
	"sync"

	"github.com/external-secrets/external-secrets-e2e/framework"
	"github.com/external-secrets/external-secrets-e2e/suites/provider/cases/common"
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
)

var cleanupOnce sync.Once

// The provider is read-only and does not implement GetAllSecrets, so the find cases are not run.
var _ = Describe("[selectel]", Label("selectel"), func() {
	f := framework.New("eso-selectel")

	// Initialization is deferred so that assertions work.
	provider := &secretStoreProvider{}

	BeforeEach(func() {
		cfg, err := loadConfigFromEnv()
		Expect(err).ToNot(HaveOccurred())
		provider.init(cfg)
		cleanupOnce.Do(provider.cleanup)
		createResources(GinkgoT().Context(), f, cfg)
	})

	DescribeTable("sync secrets", framework.TableFuncWithExternalSecret(f, provider),
		Entry(common.SimpleDataSync(f)),
		Entry(common.SyncWithoutTargetName(f)),
		Entry(common.JSONDataWithProperty(f)),
		Entry(common.JSONDataWithoutTargetName(f)),
		Entry(common.JSONDataWithTemplate(f)),
		Entry(common.JSONDataWithTemplateFromLiteral(f)),
		Entry(common.TemplateFromConfigmaps(f)),
		Entry(common.JSONDataFromSync(f)),
		Entry(common.JSONDataFromExtractProperty(f)),
		Entry(common.JSONDataFromRewrite(f)),
		Entry(common.NestedJSONWithGJSON(f)),
		Entry(common.DockerJSONConfig(f)),
		Entry(common.DataPropertyDockerconfigJSON(f)),
		Entry(common.SSHKeySync(f)),
		Entry(common.SSHKeySyncDataProperty(f)),
		Entry(common.DeletionPolicyDelete(f)),
		Entry(common.DecodingPolicySync(f)),
		Entry(common.StatusNotUpdatedAfterSuccessfulSync(f)),
		Entry(syncWithClusterSecretStore(f)),
		Entry(syncSecretVersions(f)),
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
			Expect(err).ToNot(HaveOccurred())
		}
	}
}
