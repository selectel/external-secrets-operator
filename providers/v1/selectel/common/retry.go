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
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/selectel/secretsmanager-go/secretsmanagererrors"
	ctrl "sigs.k8s.io/controller-runtime"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
)

const (
	// DefaultMaxRetries is the number of retries after the first attempt when the store does not set
	// retrySettings.maxRetries: three attempts in total, as the default retryer of the AWS SDK and the
	// default of the Vault client. It keeps a reconcile short; a longer outage is left to the next one.
	DefaultMaxRetries = 2
	// DefaultRetryInterval is the pause between attempts when retrySettings.retryInterval is not set.
	DefaultRetryInterval = time.Second
)

var log = ctrl.Log.WithName("provider").WithName("selectel")

// Retrier repeats a call that failed with a transient error.
type Retrier struct {
	// MaxRetries is the number of retries after the first attempt.
	MaxRetries int
	// Interval is the fixed pause between attempts.
	Interval time.Duration
}

// NewRetrier builds the retrier from the retrySettings of the store; nil settings and unset fields
// fall back to the defaults.
func NewRetrier(settings *esv1.SecretStoreRetrySettings) (Retrier, error) {
	retrier := Retrier{MaxRetries: DefaultMaxRetries, Interval: DefaultRetryInterval}
	if settings == nil {
		return retrier, nil
	}
	if settings.MaxRetries != nil {
		if *settings.MaxRetries < 0 {
			return Retrier{}, errors.New("retrySettings.maxRetries must not be negative")
		}
		retrier.MaxRetries = int(*settings.MaxRetries)
	}
	if settings.RetryInterval != nil {
		interval, err := time.ParseDuration(*settings.RetryInterval)
		if err != nil {
			return Retrier{}, fmt.Errorf("retrySettings.retryInterval: %w", err)
		}
		if interval < 0 {
			return Retrier{}, errors.New("retrySettings.retryInterval must not be negative")
		}
		retrier.Interval = interval
	}
	return retrier, nil
}

// Do runs call and repeats it while it fails with a transient error (see IsTransient), up to
// MaxRetries times, pausing Interval between attempts. It stops as soon as ctx is done.
func (r Retrier) Do(ctx context.Context, operation string, call func() error) error {
	for attempt := 0; ; attempt++ {
		err := call()
		if err == nil || ctx.Err() != nil || attempt >= r.MaxRetries || !IsTransient(err) {
			return err
		}
		log.V(1).Info("retrying after a transient error",
			"operation", operation, "attempt", attempt+1, "maxRetries", r.MaxRetries, "delay", r.Interval.String(), "error", err.Error())
		timer := time.NewTimer(r.Interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("%w: last error: %w", ctx.Err(), err)
		case <-timer.C:
		}
	}
}

// IsTransient reports whether a failed Selectel call is worth repeating: throttling (429), server
// errors (5xx) and network errors, except TLS certificate failures. Other client errors (4xx) and NOT_FOUND are final.
//
// The Secrets Manager SDK reports a failed round trip as INTERNAL_APP_ERROR and a broken response
// body as CANNOT_READ_RESPONSE_BODY, so both are network errors. It keeps only the text of the
// round trip error, so a certificate failure there is recognized by its description. A response with
// a JSON body and a status_text the SDK does not know is UNKNOWN_ERROR without the HTTP status code:
// it cannot be told from a 4xx and is final, like an UNKNOWN_ERROR for any other 4xx. Keystone errors
// come from gophercloud with the HTTP status code.
func IsTransient(err error) bool {
	if err == nil {
		return false
	}
	// A certificate that fails verification stays invalid on the next attempt.
	if isCertificateError(err) {
		return false
	}
	for _, transient := range []error{
		secretsmanagererrors.ErrTooManyRequestsText,
		secretsmanagererrors.ErrInternalErrorStatusText,
		secretsmanagererrors.ErrInternalAppError,
		secretsmanagererrors.ErrCannotReadBody,
	} {
		if errors.Is(err, transient) {
			return true
		}
	}
	var status interface{ GetStatusCode() int }
	if errors.As(err, &status) {
		code := status.GetStatusCode()
		return code == http.StatusTooManyRequests || code >= http.StatusInternalServerError
	}
	var netErr net.Error
	return errors.As(err, &netErr)
}

// certificateErrorTexts are the parts of the Go TLS client error texts that mean the certificate of
// the server was rejected, either by this client or by the server for the client certificate.
var certificateErrorTexts = []string{
	"x509: ",
	"tls: failed to verify certificate",
	"tls: bad certificate",
	"tls: unknown certificate",
	"tls: expired certificate",
	"tls: revoked certificate",
	"tls: certificate required",
}

// isCertificateError reports whether err is a failed verification of a TLS certificate, by the error
// type or, for the Secrets Manager SDK that flattens the error into a description, by its text.
func isCertificateError(err error) bool {
	var (
		verifyErr *tls.CertificateVerificationError
		authErr   x509.UnknownAuthorityError
		hostErr   x509.HostnameError
		certErr   x509.CertificateInvalidError
	)
	if errors.As(err, &verifyErr) || errors.As(err, &authErr) || errors.As(err, &hostErr) || errors.As(err, &certErr) {
		return true
	}
	var smErr secretsmanagererrors.Error
	if errors.As(err, &smErr) && errors.Is(smErr.Err, secretsmanagererrors.ErrInternalAppError) {
		for _, text := range certificateErrorTexts {
			if strings.Contains(smErr.Desc, text) {
				return true
			}
		}
	}
	return false
}
