# Selectel Secrets Manager

External Secrets Operator integrates with
[Selectel Secrets Manager](https://selectel.ru/services/cloud/secrets-manager/) to read secrets into Kubernetes.

The provider is **read-only**.

## Authentication

The provider authenticates as a Selectel service user with the Keystone password grant. The token is scoped to the
project set in `projectID`, and the `accountID` is used as the domain of the service user.

The token is issued on the first request to Selectel, cached and renewed 5 minutes before it expires. If Secrets
Manager rejects a token, for example a revoked one, the provider gets a new token and repeats the request once within
the same sync, whatever the `retrySettings` of the store are. A changed password produces a new token on the next sync.

The address of Secrets Manager is not configured in the store: it is the public URL of the `secrets-manager` service in
the service catalog that Keystone returns with the token. If the catalog has no such URL, or has different ones,
requests fail with a `CANNOT_FORMAT_ENDPOINT` error. The error is written to the controller logs, the status of the
store only carries a general message.

### Preparing access

1. Create a service user. In the Selectel control panel open **Service users** (`/iam/service-users`) and click
   **Add user**. Enter the **Username**, set a **Password** (at least 20 characters, with numbers, Latin letters in
   both cases and special symbols) and select the project the secrets belong to.
2. Grant the user a role for Secrets Manager in that project:
    * `secrets.consumer` — view secrets including their values, for use by an application, without management
      permissions. It is the role this provider needs to read values.
    * `secrets.viewer` — view secrets and their metadata without access to values, so it is not enough to read them.
    * `secrets.admin` — manage secrets.

   The store validation lists the secrets of the project, so the role must allow that as well.
3. Find the identifiers the store needs:
    * `accountID` — the **Account ID** of your account, the same value you enter to log in to the control panel.
    * `projectID` — the **ID** of the project, shown in the project list under **Projects** and in the project
      settings.
4. Store the service user name and password in a Kubernetes `Secret`:

   ```shell
   kubectl create secret generic selectel-credentials \
     --from-literal=username='<service user name>' \
     --from-literal=password='<service user password>'
   ```

5. Reference the keys of that `Secret` from the store, see [SecretStore](#secretstore).

### Creating a Selectel secret

To make External Secrets Operator sync a Kubernetes `Secret` with a Selectel secret:

* Open **Secrets Manager** in the Selectel control panel and select the project.
* Click **Add secret**.
* Fill in **Secret key** (allowed characters: `A-Z`, `a-z`, `0-9`, `_` and `-`), an optional description and the value.
  The value can be any arbitrary data, including JSON, up to 256 KB.
* Save the secret. The value becomes the current version; further versions can be added with **Add version**.

The secret key is the `key` of the `ExternalSecret` data, see [ExternalSecret](#externalsecret).

## SecretStore

```yaml
{% include 'selectel-secret-store.yaml' %}
```

| Field                     | Description                                                                                                 |
|---------------------------|-------------------------------------------------------------------------------------------------------------|
| `accountID`               | Selectel account ID. Used as the domain name of the service user. Required.                                 |
| `projectID`               | ID of the project the token is scoped to. Required.                                                         |
| `auth.secretRef.username` | Reference to the `Secret` key with the service user name. Required.                                         |
| `auth.secretRef.password` | Reference to the `Secret` key with the service user password. Required.                                     |
| `authURL`                 | Keystone endpoint. Defaults to `https://cloud.api.selcloud.ru/identity/v3`.                                 |
| `caBundle`                | Base64 encoded PEM CA bundle used to verify the TLS certificates of Keystone and Secrets Manager. Optional. |
| `caProvider`              | Reads the CA bundle from a `Secret` or a `ConfigMap`. Optional.                                             |

For a `ClusterSecretStore`, set `namespace` in `username` and `password` references, see
[ClusterSecretStore](#clustersecretstore).

Set `caBundle` or `caProvider` when Keystone at `authURL`, or Secrets Manager at the address from its service catalog,
has a certificate issued by a private CA. The bundle replaces the system roots for both Keystone and Secrets Manager
requests. For a `ClusterSecretStore`, `caProvider.namespace` is required. Requests to Keystone and Secrets Manager time
out after 5 seconds.

The store validation lists the secrets of the project, so the service user needs permission to do that.

## ClusterSecretStore

A `ClusterSecretStore` can be used from `ExternalSecret`s of any namespace. It does not belong to a namespace, so the
`username` and `password` references must set the `namespace` of the `Secret` with the credentials. When `caProvider`
is used, its `namespace` is required as well.

```yaml
{% include 'selectel-cluster-secret-store.yaml' %}
```

Refer to it from an `ExternalSecret` with `secretStoreRef.kind: ClusterSecretStore`.

## ExternalSecret

```yaml
{% include 'selectel-external-secret.yaml' %}
```

* `key` is the name of the secret in Selectel Secrets Manager.
* `version` is optional. An empty value or `latest` reads the current version, a number reads that exact version.
* `property` is optional. It selects one field of a JSON secret value; nested fields are addressed with a
  [gjson](https://github.com/tidwall/gjson/blob/master/SYNTAX.md) path, for example `database.password`.
  A top-level key that equals `property` is matched first, so a field named `db.password` is read with
  `property: db.password`.
* Within one sync of a client, references to the same `key` and `version` cost one API request; the next sync
  reads the secret again.
* `dataFrom.extract` requires the secret value to be a JSON object. Each field becomes a key of the resulting
  Kubernetes `Secret`; string values are used as is, other JSON values are stored in their JSON form.

### JSON secret values

The value of a Selectel secret can be any data, including JSON. Use `property` to read one field of a JSON value and
`dataFrom.extract` to read all its fields. Nested fields and array items are addressed with
[gjson syntax](https://github.com/tidwall/gjson/blob/master/SYNTAX.md).

Consider the following JSON object stored in the secret `friendslist`:

```json
{
  "name": {"first": "Tom", "last": "Anderson"},
  "friends": [
    {"first": "Dale", "last": "Murphy"},
    {"first": "Roger", "last": "Craig"},
    {"first": "Jane", "last": "Murphy"}
  ],
  "db.password": "exact"
}
```

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: selectel-json
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: SecretStore
    name: selectel
  target:
    name: selectel-json
  data:
    # A nested field: "Tom".
    - secretKey: first-name
      remoteRef:
        key: friendslist
        property: name.first
    # An array item: "Roger".
    - secretKey: second-friend
      remoteRef:
        key: friendslist
        property: friends.1.first
    # A key that has a dot in its name: "exact". The exact key takes priority over the gjson path.
    - secretKey: db-password
      remoteRef:
        key: friendslist
        property: db.password
```

A JSON string is stored as is, any other JSON value (object, array, number, boolean) in its JSON form.

### Versions

A Selectel secret keeps its values as numbered versions, one of which is current (active). A new version does not
have to become current, and the current one can be switched back to an older version. The `version` of the
`remoteRef` is either `latest` (the same as an empty value) or the number of a version. A number reads that exact
version, which never changes. `latest` reads the current version, not the newest one: on the next sync it picks up a
version once it is made current, including a switch back to an older version.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: selectel-versions
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: SecretStore
    name: selectel
  target:
    name: selectel-versions
  data:
    - secretKey: pinned-api-key
      remoteRef:
        key: production-api-key
        version: "2"
    - secretKey: current-api-key
      remoteRef:
        key: production-api-key
        version: latest
```

Version numbers start with 1. Any value of `version` that is neither `latest` nor a number fails the sync with an
`invalid secret version` error. A number is passed to the Selectel client library as is: it refuses `version: "0"`
with an `INCORRECT_REQUEST` error (`version must be greater than zero`) without sending a request, and a version that
does not exist fails the sync as a missing secret.

### Find secrets by name

`dataFrom.find.name.regexp` reads all secrets of the project whose key matches the regular expression. The keys of the
secrets become the keys of the resulting Kubernetes `Secret`, the values are their current versions, the same as
`version: latest`. Use `rewrite` to change the keys.

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: selectel-find
spec:
  refreshInterval: 1h
  secretStoreRef:
    kind: SecretStore
    name: selectel
  target:
    name: selectel-find
  dataFrom:
    - find:
        name:
          regexp: "^app-"
      rewrite:
        - regexp:
            source: "app-(.*)"
            target: "$1"
```

The provider lists the secrets of the project and then reads each matching one, so a broad expression costs one API
request per secret. `find.tags` and `find.path` are not supported: Selectel Secrets Manager has neither tags nor
paths, and the sync fails with an error if they are set. A secret deleted after the listing and before it is read
is skipped: the other matching secrets are still synced, and the next refresh lists the project again.

## Retries

The provider honors the `retrySettings` of the store. Keystone token requests and the `Get` and `List` calls to the
Secrets Manager API are repeated when they fail with HTTP 429 (too many requests), a 5xx error, whatever its body, or a
network error. Other 4xx errors, a missing secret among them, are not retried, and neither are certificate errors or
TLS alerts sent by the server. Pending retries stop when the sync is canceled.

* `maxRetries` is the number of retries after the first attempt. The default is `2`; `0` turns retries off.
* `retryInterval` is the fixed pause between attempts, a Go duration such as `500ms`. The default is `1s`.

The lookup of the Secrets Manager address in the service catalog, which requests a token when there is none, and the API
request itself count their retries separately, so one call may make up to `maxRetries` retries for each. The repeat with
a new token after a rejected one does not count towards `maxRetries`.

## Limitations

* `PushSecret` is not supported: the store is read-only, so pushing, deleting and checking the existence of remote
  secrets return an error.
* `dataFrom.find` supports only `name`: `find.tags` and `find.path` return an error, see
  [Find secrets by name](#find-secrets-by-name).
* `metadataPolicy: Fetch` is not supported: the secret value is never returned in place of its metadata, the
  sync fails with the error `metadataPolicy Fetch is not supported`.
