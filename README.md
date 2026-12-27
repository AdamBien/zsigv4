# zsigv4

zsigv4 signs AWS requests with [Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html) in plain Java 25, without the AWS SDK. One source file to copy into a zero-dependency CLI or script: it reads credentials and region from the environment, returns the signing headers for `java.net.http` and classifies AWS failures. Tested against the signing examples AWS publishes.

## Use

Copy [`ZSigV4.java`](src/main/java/airhacks/zsigv4/ZSigV4.java) into the project. It needs the JDK and nothing else.

```java
var access = ZSigV4.fromEnvironment();
var address = URI.create(access.endpoint("polly") + "/v1/voices?LanguageCode=" + ZSigV4.encoded("de-DE"));
var request = access.request("polly", "GET", address, Map.of(), new byte[0])
        .timeout(Duration.ofSeconds(10))
        .build();
try (var client = HttpClient.newHttpClient()) {
    var response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
    if (response.statusCode() / 100 != 2) {
        throw ZSigV4.Failure.from(response);
    }
    // response.body() is the answer of the service
} catch (IOException | InterruptedException e) {
    throw ZSigV4.Failure.unavailable(e);
}
```

- `request(service, method, address, headers, payload)` returns a signed `HttpRequest.Builder`. The given headers are sent and signed.
- `headers(service, method, address, headers, payload, now)` returns only the headers to add (`x-amz-date`, `x-amz-security-token`, `authorization`, for Amazon S3 also `x-amz-content-sha256`), for a request built elsewhere.
- `service` is the name AWS signs with, `endpoint(name)` takes the name that starts the host. They differ for some services: Bedrock signs as `bedrock` and answers at `bedrock-runtime`.
- Encode query names and values with `ZSigV4.encoded`. AWS signs RFC 3986 encoding only: a space is `%20`, never `+`.
- For Amazon S3, sign as `s3` and encode every segment of the object key with `ZSigV4.encoded`, leaving the `/` between them as it is.

## Environment

| Variable | Meaning |
|---|---|
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` | required |
| `AWS_SESSION_TOKEN` | optional, for temporary credentials |
| `AWS_REGION`, then `AWS_DEFAULT_REGION` | region, `us-east-1` when neither is set |
| `AWS_ENDPOINT_URL_<NAME>`, then `AWS_ENDPOINT_URL` | replaces the address of a service, e.g. `AWS_ENDPOINT_URL_BEDROCK_RUNTIME` |

The endpoint variables are the seam for tests: point them at a local stand-in. `ZSigV4.from(Map)` takes the environment as a map, so a test passes its own.

zsigv4 does not read `~/.aws`. With AWS IAM Identity Center (SSO), export the credentials of the signed-in profile first:

```
eval "$(aws configure export-credentials --format env)"
```

## Failures

`ZSigV4.Failure` is an unchecked exception with a `kind()`, the `type()` AWS names and a `reason()`.

| Kind | When |
|---|---|
| `ACCESS_MISSING` | key id or secret key is not in the environment; no request is sent |
| `ACCESS_EXPIRED` | AWS answers `ExpiredToken` or `ExpiredTokenException` |
| `ACCESS_DENIED` | AWS does not accept the credentials, the signature or the permission; HTTP 401 and 403 |
| `THROTTLED` | AWS answers with a throttling type, such as `SlowDown` from Amazon S3, or HTTP 429 |
| `UNAVAILABLE` | the service is not reached or answers with HTTP 5xx |
| `REFUSED` | every other answer without success, e.g. a validation error |

AWS names the error in the `x-amzn-ErrorType` header, in a JSON body or in an XML body, depending on the service. `Failure.from` reads all three.

## Not covered

- Amazon S3 variants that sign with another name than `s3`, such as S3 Express One Zone, and streamed (chunked) uploads
- presigned URLs
- Signature Version 4A (multi-region)
- removal of dot segments (`/a/../b`) from a path
- retries: `THROTTLED` and `UNAVAILABLE` tell the caller when one makes sense

## Build and test

Built with [zb](https://github.com/AdamBien/zb), tested with [zunit](https://github.com/AdamBien/zunit); both on the `PATH`:

```
zb
```

- `SignatureTest`: the example from the AWS Signature Version 4 documentation and eight cases of the AWS Signature Version 4 test suite, with the signatures AWS publishes; three more cases for a session token, an encoded path and a host with a port; the four examples of the [Amazon S3 documentation](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html)
- `WireTest`: a request sent through `java.net.http` arrives with the host, headers, query and payload that were signed
- `S3WireTest`: an encoded object key and the payload hash arrive as they were signed
- `FailureTest`: the three shapes in which AWS answers a refused request
- `AccessTest`: credentials, region and endpoint from the environment

Live check against AWS, with credentials in the environment. It asks AWS STS for the caller identity, which needs no permission:

```
java -jar zbo/zsigv4.jar
```

A printed ARN means AWS accepted the signature.
