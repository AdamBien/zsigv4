import airhacks.zsigv4.ZSigV4;
import airhacks.zsigv4.ZSigV4.Failure;

void main() {
    var nothing = ZSigV4.from(Map.of());
    var expectedMissing = List.of("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY");
    assert expectedMissing.equals(nothing.missingParts()) : "expected %s but got %s".formatted(expectedMissing, nothing.missingParts());

    var blank = ZSigV4.from(Map.of("AWS_ACCESS_KEY_ID", "id", "AWS_SECRET_ACCESS_KEY", "  "));
    var expectedBlank = List.of("AWS_SECRET_ACCESS_KEY");
    assert expectedBlank.equals(blank.missingParts()) : "expected %s but got %s".formatted(expectedBlank, blank.missingParts());

    record Region(Map<String, String> environment, String expected) {}
    var regions = List.of(
        new Region(Map.of("AWS_REGION", "eu-central-1", "AWS_DEFAULT_REGION", "eu-west-1"), "eu-central-1"),
        new Region(Map.of("AWS_DEFAULT_REGION", "eu-west-1"), "eu-west-1"),
        new Region(Map.of(), "us-east-1"));
    for (var r : regions) {
        var region = ZSigV4.from(r.environment()).region();
        assert r.expected().equals(region) : "for %s expected region %s but got %s".formatted(r.environment(), r.expected(), region);
    }

    record Endpoint(Map<String, String> environment, String name, String expected) {}
    var endpoints = List.of(
        new Endpoint(Map.of("AWS_REGION", "eu-central-1"), "polly", "https://polly.eu-central-1.amazonaws.com"),
        new Endpoint(Map.of(), "bedrock-runtime", "https://bedrock-runtime.us-east-1.amazonaws.com"),
        new Endpoint(Map.of("AWS_ENDPOINT_URL", "http://localhost:4566"), "polly", "http://localhost:4566"),
        new Endpoint(Map.of("AWS_ENDPOINT_URL", "http://localhost:4566", "AWS_ENDPOINT_URL_BEDROCK_RUNTIME", "http://127.0.0.1:9000"), "bedrock-runtime", "http://127.0.0.1:9000"),
        new Endpoint(Map.of("AWS_ENDPOINT_URL_BEDROCK_RUNTIME", "http://127.0.0.1:9000"), "polly", "https://polly.us-east-1.amazonaws.com"));
    for (var e : endpoints) {
        var endpoint = ZSigV4.from(e.environment()).endpoint(e.name());
        assert URI.create(e.expected()).equals(endpoint) : "for %s and %s expected %s but got %s".formatted(e.environment(), e.name(), e.expected(), endpoint);
    }

    try {
        nothing.request("polly", "GET", URI.create("https://polly.us-east-1.amazonaws.com/v1/voices"), Map.of(), new byte[0]);
        throw new AssertionError("expected a failure for a request without credentials");
    } catch (Failure failure) {
        assert failure.kind() == Failure.Kind.ACCESS_MISSING && failure.reason().contains("AWS_ACCESS_KEY_ID")
            : "expected ACCESS_MISSING naming AWS_ACCESS_KEY_ID but got %s: %s".formatted(failure.kind(), failure.reason());
    }

    var encoded = ZSigV4.encoded("a b/c+d*e~f=ü");
    var expectedEncoded = "a%20b%2Fc%2Bd%2Ae~f%3D%C3%BC";
    assert expectedEncoded.equals(encoded) : "expected %s but got %s".formatted(expectedEncoded, encoded);
}
