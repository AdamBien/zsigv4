import airhacks.zsigv4.ZSigV4;

static final String KEY_ID = "AKIDEXAMPLE";
static final String SECRET_KEY = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
static final Instant PUBLISHED = Instant.parse("2015-08-30T12:36:00Z");
static final Instant S3_PUBLISHED = Instant.parse("2013-05-24T00:00:00Z");
static final Instant COMPUTED = Instant.parse("2026-12-22T10:15:00Z");
static final String EXAMPLE = "https://example.amazonaws.com";
static final String BUCKET = "https://examplebucket.s3.amazonaws.com";
static final byte[] NOTHING = new byte[0];

record Case(String name, Map<String, String> environment, String service, String method, String address,
        Map<String, String> headers, byte[] payload, Instant now, String signedNames, String signature) {}

/// The first nine signatures are published by AWS: the example of the Signature Version 4 documentation
/// and cases of the AWS Signature Version 4 test suite. The three computed cases cover what the published cases
/// leave out and are pinned to an independent computation that reproduces all nine published ones.
/// The S3 signatures are the four examples of the Amazon S3 documentation, which uses its own credentials:
/// https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sig-v4-header-based-auth.html
void main() {
    var keys = Map.of("AWS_ACCESS_KEY_ID", KEY_ID, "AWS_SECRET_ACCESS_KEY", SECRET_KEY);
    var withToken = Map.of("AWS_ACCESS_KEY_ID", KEY_ID, "AWS_SECRET_ACCESS_KEY", SECRET_KEY, "AWS_SESSION_TOKEN", "TOKEN", "AWS_REGION", "eu-central-1");
    var s3Keys = Map.of("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
    var form = Map.of("Content-Type", "application/x-www-form-urlencoded");
    var cases = List.of(
        new Case("AWS documentation: IAM ListUsers", keys, "iam", "GET", "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            Map.of("Content-Type", "application/x-www-form-urlencoded; charset=utf-8"), NOTHING, PUBLISHED,
            "content-type;host;x-amz-date", "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"),
        new Case("get-vanilla", keys, "service", "GET", EXAMPLE + "/", Map.of(), NOTHING, PUBLISHED,
            "host;x-amz-date", "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"),
        new Case("post-vanilla", keys, "service", "POST", EXAMPLE + "/", Map.of(), NOTHING, PUBLISHED,
            "host;x-amz-date", "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"),
        new Case("get-vanilla-query-order-key-case", keys, "service", "GET", EXAMPLE + "/?Param2=value2&Param1=value1", Map.of(), NOTHING, PUBLISHED,
            "host;x-amz-date", "b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"),
        new Case("get-vanilla-empty-query-key", keys, "service", "GET", EXAMPLE + "/?Param1=value1", Map.of(), NOTHING, PUBLISHED,
            "host;x-amz-date", "a67d582fa61cc504c4bae71f336f98b97f1ea3c7a6bfe1b6e45aec72011b9aeb"),
        new Case("get-unreserved", keys, "service", "GET", EXAMPLE + "/-._~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", Map.of(), NOTHING, PUBLISHED,
            "host;x-amz-date", "07ef7494c76fa4850883e2b006601f940f8a34d404d0cfa977f52a65bbf5f24f"),
        new Case("post-x-www-form-urlencoded", keys, "service", "POST", EXAMPLE + "/", form, "Param1=value1".getBytes(StandardCharsets.UTF_8), PUBLISHED,
            "content-type;host;x-amz-date", "ff11897932ad3f4e8b18135d722051e5ac45fc38421b1da7b9d196a0fe09473a"),
        new Case("post-header-key-sort", keys, "service", "POST", EXAMPLE + "/", Map.of("My-Header1", "value1"), NOTHING, PUBLISHED,
            "host;my-header1;x-amz-date", "c5410059b04c1ee005303aed430f6e6645f61f4dc9e1461ec8f8916fdf18852c"),
        new Case("get-header-value-trim", keys, "service", "GET", EXAMPLE + "/", Map.of("My-Header1", " value1", "My-Header2", " \"a   b   c\""), NOTHING, PUBLISHED,
            "host;my-header1;my-header2;x-amz-date", "acc3ed3afb60bb290fc8d2dd0098b9911fcaa05412b367055dee359757a9c736"),
        new Case("computed: session token, region, payload", withToken, "polly", "POST", "https://polly.eu-central-1.amazonaws.com/v1/speech",
            Map.of("Content-Type", "application/json"), "{\"Text\":\"Hello\"}".getBytes(StandardCharsets.UTF_8), COMPUTED,
            "content-type;host;x-amz-date;x-amz-security-token", "f928fb10666ec0b4f70d2ca6039d046c1097cdf021d9aac65adff77c44432784"),
        new Case("computed: encoded path, query ordered by name then value", keys, "bedrock", "GET",
            "https://bedrock-runtime.us-east-1.amazonaws.com/model/anthropic.claude-3%3A1/converse?b=2&a=1&a=%20x", Map.of(), NOTHING, COMPUTED,
            "host;x-amz-date", "5e1878afa804bb250f2fbb81709aa774b7101b60459234c5e7f51bf7733e8d6e"),
        new Case("computed: host with a port", keys, "polly", "GET", "http://127.0.0.1:8080/v1/voices?NextToken=a%20b%2Fc", Map.of(), NOTHING, COMPUTED,
            "host;x-amz-date", "65aaceb2d565d274b6d6cae5321f905ad0a1eb1b7716cd69151de81dbeb994b3"),
        new Case("S3 documentation: GET Object", s3Keys, "s3", "GET", BUCKET + "/test.txt", Map.of("Range", "bytes=0-9"), NOTHING, S3_PUBLISHED,
            "host;range;x-amz-content-sha256;x-amz-date", "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
        new Case("S3 documentation: PUT Object, encoded key", s3Keys, "s3", "PUT", BUCKET + "/test%24file.text",
            Map.of("Date", "Fri, 24 May 2013 00:00:00 GMT", "x-amz-storage-class", "REDUCED_REDUNDANCY"), "Welcome to Amazon S3.".getBytes(StandardCharsets.UTF_8), S3_PUBLISHED,
            "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"),
        new Case("S3 documentation: GET Bucket Lifecycle", s3Keys, "s3", "GET", BUCKET + "/?lifecycle", Map.of(), NOTHING, S3_PUBLISHED,
            "host;x-amz-content-sha256;x-amz-date", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"),
        new Case("S3 documentation: List Objects", s3Keys, "s3", "GET", BUCKET + "/?max-keys=2&prefix=J", Map.of(), NOTHING, S3_PUBLISHED,
            "host;x-amz-content-sha256;x-amz-date", "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7")
    );
    for (var c : cases) {
        var access = ZSigV4.from(c.environment());
        var added = access.headers(c.service(), c.method(), URI.create(c.address()), c.headers(), c.payload(), c.now());
        var day = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC).format(c.now());
        var expected = "AWS4-HMAC-SHA256 Credential=%s/%s/%s/%s/aws4_request, SignedHeaders=%s, Signature=%s"
            .formatted(c.environment().get("AWS_ACCESS_KEY_ID"), day, access.region(), c.service(), c.signedNames(), c.signature());
        assert expected.equals(added.get("authorization"))
            : "%s — expected authorization '%s' but got '%s'".formatted(c.name(), expected, added.get("authorization"));
        var expectedNames = new HashSet<>(Set.of("authorization", "x-amz-date"));
        if (c.environment().containsKey("AWS_SESSION_TOKEN")) {
            expectedNames.add("x-amz-security-token");
        }
        if (c.service().equals("s3")) {
            expectedNames.add("x-amz-content-sha256");
        }
        assert expectedNames.equals(added.keySet())
            : "%s — expected the added headers %s but got %s".formatted(c.name(), expectedNames, added.keySet());
    }
}
