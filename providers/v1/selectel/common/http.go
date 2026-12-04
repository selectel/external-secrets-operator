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
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

// httpTimeout bounds every Keystone and Selectel API call, so an unresponsive endpoint
// cannot hang the reconcile worker.
const httpTimeout = 5 * time.Second

// FetchCABundle returns the PEM bundle from caBundle or caProvider, nil if none is set.
func FetchCABundle(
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

// NewHTTPClient builds the HTTP client for Keystone and Selectel API calls. A non-empty
// caBundle replaces the system roots.
func NewHTTPClient(caBundle []byte) (*http.Client, error) {
	transport, err := esutils.CloneDefaultHTTPTransport()
	if err != nil {
		return nil, fmt.Errorf("failed to build HTTP transport: %w", err)
	}
	// Go 1.27 keeps "h2" in the cloned config's NextProtos, while ForceAttemptHTTP2 is off and
	// the transport speaks only HTTP/1.1: the server picks h2 via ALPN and the response is garbage.
	if transport.TLSClientConfig != nil {
		transport.TLSClientConfig.NextProtos = nil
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
