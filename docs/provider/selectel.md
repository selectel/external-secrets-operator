# Selectel Secrets Manager

External Secrets Operator integrates with [Selectel Secrets Manager](https://selectel.ru/services/cloud/secrets-manager/)
to read secrets into Kubernetes.

The provider is **read-only**.

## Authentication

The provider authenticates as a Selectel service user with the Keystone password grant. The token is scoped to the
project set in `projectID`, and the `accountID` is used as the domain of the service user.

1. Create a service user in your Selectel account and grant it a role with access to Secrets Manager in the project.
2. Store the user name and password in a Kubernetes `Secret`.
3. Reference the keys of that `Secret` from the store.

The issued token is cached and renewed shortly before it expires, or dropped when Selectel rejects it. A changed
password produces a new token on the next sync.

## SecretStore

```yaml
{% include 'selectel-secret-store.yaml' %}
```

| Field                      | Description                                                                                                      |
|----------------------------|------------------------------------------------------------------------------------------------------------------|
| `accountID`                | Selectel account ID. Used as the domain name of the service user. Required.                                      |
| `projectID`                | ID of the project the token is scoped to. Required.                                                              |
| `auth.secretRef.username`  | Reference to the `Secret` key with the service user name. Required.                                              |
| `auth.secretRef.password`  | Reference to the `Secret` key with the service user password. Required.                                          |
| `authURL`                  | Keystone endpoint. Defaults to `https://cloud.api.selcloud.ru/identity/v3`.                                      |
| `apiURL`                   | Secrets Manager endpoint. Defaults to the endpoint of the Selectel SDK.                                          |
| `caBundle`                 | Base64 encoded PEM CA bundle used to verify the TLS certificates of `authURL` and `apiURL`. Optional.            |
| `caProvider`               | Reads the CA bundle from a `Secret` or a `ConfigMap`. Optional.                                                  |

For a `ClusterSecretStore`, set `namespace` in `username` and `password` references.

Set `caBundle` or `caProvider` when `authURL` or `apiURL` points to an endpoint with a certificate issued by a private
CA. The bundle replaces the system roots for both Keystone and Secrets Manager requests. For a `ClusterSecretStore`,
`caProvider.namespace` is required. Requests to Keystone and Secrets Manager time out after 5 seconds.

The store validation lists the secrets of the project, so the service user needs permission to do that.

## ExternalSecret

```yaml
{% include 'selectel-external-secret.yaml' %}
```

* `key` is the name of the secret in Selectel Secrets Manager.
* `version` is optional. An empty value or `latest` reads the current version, a number reads that exact version.
* `property` is optional. It selects one field of a JSON secret value; nested fields are addressed with a
  [gjson](https://github.com/tidwall/gjson/blob/master/SYNTAX.md) path, for example `database.password`.
* `dataFrom.extract` requires the secret value to be a JSON object. Each field becomes a key of the resulting
  Kubernetes `Secret`; string values are used as is, other JSON values are stored in their JSON form.

## Limitations

* `PushSecret` is not supported: the store is read-only, so pushing, deleting and checking the existence of remote
  secrets return an error.
* `dataFrom.find` (search by name or tags) is not supported.
