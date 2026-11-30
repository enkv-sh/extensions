# AWS Secrets Manager output

This module implements an output plugin for AWS Secrets Manager. Its native
command embeds `cmd/enkv-output-aws-secrets-manager/plugin.json` and serves the
public output SDK. Settings, AWS target interpretation, credential discovery,
request construction and response checks belong to this module.

## Settings and values

A destination needs an explicit twelve-digit account and a supported commercial
region:

```json
{"account":"123456789012","region":"ap-southeast-2"}
```

The account and region are required strings. The optional `value_type` is
`string` by default. Set `value_type: binary` to deliver arbitrary bytes.
Null, empty, incorrectly cased, non-string, unknown and duplicate fields are
refused. `account` is exactly twelve decimal digits. `region` must occur in
the plugin's [commercial-region list](profile/profile.go); GovCloud and China
partitions are unsupported. Entry names use 1–512 ASCII bytes from
`A–Z a–z 0–9 / _ + = . @ -`.

Merge this fragment into an existing valid application configuration:

```yaml
outputs:
  destinations:
    primary:
      plugin: aws-secrets-manager
      settings:
        account: "123456789012"
        region: ap-southeast-2
  routing:
    default: [primary]
```

Each entry name becomes the secret name. The plugin validates the name and
constructs its planned ARN from these settings. Passive normalization and target
interpretation use no credentials or service calls. Canonical validation checks
the exact retained settings without adding defaults.

The supported actions are create empty, write value, delete owned and delete
reserved slot. Writes accept 1–65,536 delivered bytes in either mode. The entry's
`output_encoding` first selects raw or standard padded Base64 bytes. String
mode requires valid UTF-8 and writes those exact bytes as `SecretString`.
Binary mode writes them as `SecretBinary`, with AWS transport Base64 applied
inside the plugin. Empty application values cannot use the value-write action.

| `value_type` | `output_encoding` | Input | AWS value |
|---|---|---|---|
| omitted or `string` | `raw` | `hello` | `SecretString` text `hello` |
| `string` | `base64` | bytes `00 FF` | `SecretString` text `AP8=` |
| `binary` | `raw` | bytes `00 FF` | `SecretBinary` bytes `00 FF` |
| `binary` | `base64` | bytes `00 FF` | `SecretBinary` ASCII bytes `AP8=` |

Creation returns the complete service-assigned ARN and a consumer reference with
`?stage=AWSCURRENT`. Until its acknowledgement, a planned ARN does not establish
that consumer reference. Retained target data preserve the account, region and
secret name for guarded deletion after an output binding is removed.

The plugin has no policy, KMS-key, replica, rotation or endpoint settings. It
creates an empty secret, writes the selected value field with `AWSCURRENT`, and requests
seven-day recovery on deletion. A deletion acknowledgement establishes the
accepted schedule, not permanent erasure. See the AWS API contracts for
[creation](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_CreateSecret.html),
[value writes](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_PutSecretValue.html)
and [deletion](https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_DeleteSecret.html).

## Upgrade an existing destination

Update applications that read `SecretBinary` to read the selected field before
publishing a string version. Set `value_type: binary` in ordinary destination
settings before apply and publication when the application needs to keep binary
values. An exact recovered canonical destination with only account and region
retains its historical binary selection.

Installing, opening, preparing or applying configuration alone leaves the remote
version in place. A field-only edit schedules one eligible value write at the
same ARN, and that write creates a new `AWSCURRENT` version. Previous versions
keep their original field. Repeating an acknowledged publication is a no-op.
ECS receives an injected environment value at task startup, so start a fresh task
after publication. [ECS startup behavior](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/secrets-envvar-secrets-manager.html)

## Credentials and effects

The plugin uses the pinned AWS SDK's standard credential provider chain inside
its native process. Its descriptor declares the SDK route's environment names;
ENKV transports those bounded inputs privately after admission. Shared config,
SSO and other SDK sources keep their normal trusted file/helper requirements.
Credentials do not belong in destination settings or installation metadata.
For environment credentials, set `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`
and, for temporary credentials, `AWS_SESSION_TOKEN`. `AWS_PROFILE` can select
an existing shared configuration. The pinned client is AWS SDK core `v1.39.0`
with config `v1.31.7`; see the
[SDK credential sources](https://docs.aws.amazon.com/sdk-for-go/v2/developer-guide/configure-gosdk.html#specifying-credentials).
The acting identity needs the applicable `secretsmanager:CreateSecret`,
`secretsmanager:PutSecretValue` and `secretsmanager:DeleteSecret` permissions.
The plugin does not create IAM grants.

Preparation captures credentials and makes a bounded read-only STS identity
check for the declared account before payload delivery. Each prepared invocation
allows one admitted mutation and disposes its private copies on close. A lost
reply preserves uncertainty; the implementation does not resend the mutation.
Credential discovery and a successful identity check do not establish IAM
permission for a later Secrets Manager operation.

## Build and select

Start with the [public source layout and build setup](../../../distribution/README.md).
Use the [public artifact tool](../../../sdk/artifact/README.md) with the module's
pinned dependencies and an explicit workspace:

```sh
enkv-plugin-build -directory /absolute/aws-secrets-manager -descriptor cmd/enkv-output-aws-secrets-manager/plugin.json -command ./cmd/enkv-output-aws-secrets-manager -output /absolute/builds/aws-secrets-manager -workspace /absolute/go.work
enkv-plugin-build -verify /absolute/builds/aws-secrets-manager
```

Explicitly trust the captured local build for one application, then select
`plugin: aws-secrets-manager` with the settings above in its output declaration.
The [local installation guide](../../../distribution/local-installation.md)
describes user settings and immutable capture. A modified local build uses the
same public family contract without an ENKV rebuild or publication requirement.

From this module in the detached public workspace, with dependencies available:

```sh
GOWORK=/ABSOLUTE/PUBLIC/go.work GOTOOLCHAIN=local go test ./...
```

The tests use controlled requests and responses. Actual service access and
permissions require separately authorized provider execution.
