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

// Package selectel contains the e2e cases of the Selectel Secrets Manager provider.
package selectel

import (
	"fmt"
	"os"
)

// config holds the Selectel project and service user the e2e suite runs against.
type config struct {
	username  string
	password  string
	accountID string
	projectID string
	// authURL and apiURL are optional: the defaults of the provider are used when empty.
	authURL string
	apiURL  string
}

func loadConfigFromEnv() (*config, error) {
	var cfg config
	for _, field := range []struct {
		name string
		dst  *string
	}{
		{"SELECTEL_USERNAME", &cfg.username},
		{"SELECTEL_PASSWORD", &cfg.password},
		{"SELECTEL_ACCOUNT_ID", &cfg.accountID},
		{"SELECTEL_PROJECT_ID", &cfg.projectID},
	} {
		value, err := getEnv(field.name)
		if err != nil {
			return nil, err
		}
		*field.dst = value
	}
	cfg.authURL = os.Getenv("SELECTEL_AUTH_URL")
	cfg.apiURL = os.Getenv("SELECTEL_API_URL")
	return &cfg, nil
}

func getEnv(name string) (string, error) {
	value := os.Getenv(name)
	if value == "" {
		return "", fmt.Errorf("environment variable %q is not set", name)
	}
	return value, nil
}
