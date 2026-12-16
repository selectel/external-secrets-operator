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
	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/cache"
)

// cacheSize bounds the per-store caches of tokens and HTTP clients. When a cluster has more stores,
// the least recently used one only gets a new token or connection on its next reconcile.
const cacheSize = 1 << 9

// StoreRef identifies a store for the runtime caches: the key is its name, namespace and kind, the
// version is its ResourceVersion, so an updated store never gets what was cached for its older spec.
type StoreRef struct {
	Key     cache.Key
	Version string
}

// NewStoreRef returns the reference of store. A ClusterSecretStore is validated to name the namespace
// of its credentials, so its token never depends on the namespace of the ExternalSecret.
func NewStoreRef(store esv1.GenericStore) StoreRef {
	meta := store.GetObjectMeta()
	return StoreRef{
		Key:     cache.Key{Name: meta.Name, Namespace: meta.Namespace, Kind: store.GetKind()},
		Version: meta.ResourceVersion,
	}
}
