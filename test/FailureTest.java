import module jdk.httpserver;
import module java.net.http;
import airhacks.zsigv4.ZSigV4.Failure;
import airhacks.zsigv4.ZSigV4.Failure.Kind;

record Answer(int status, String typeHeader, String body) {}
record Case(String name, Answer answer, Kind kind, String type, String reason) {}

Answer answer;

/// AWS answers a refused request in three shapes, depending on the service:
/// the type in a header with a JSON body, the type inside the JSON body, or an XML body.
void main() throws Exception {
    var cases = List.of(
        new Case("expired token, type in the header", new Answer(403, "ExpiredTokenException:http://internal.amazon.com/coral/com.amazon.coral.service/", "{\"message\":\"The security token included in the request is expired\"}"),
            Kind.ACCESS_EXPIRED, "ExpiredTokenException", "The security token included in the request is expired"),
        new Case("expired token, XML body", new Answer(403, null, "<ErrorResponse><Error><Type>Sender</Type><Code>ExpiredToken</Code><Message>The security token included in the request is expired</Message></Error></ErrorResponse>"),
            Kind.ACCESS_EXPIRED, "ExpiredToken", "The security token included in the request is expired"),
        new Case("unknown credentials, type in the JSON body", new Answer(400, null, "{\"__type\":\"com.amazon.coral.service#UnrecognizedClientException\",\"message\":\"The security token included in the request is invalid.\"}"),
            Kind.ACCESS_DENIED, "UnrecognizedClientException", "The security token included in the request is invalid."),
        new Case("wrong signature, capital Message", new Answer(403, "InvalidSignatureException", "{\"Message\":\"The request signature we calculated does not match the signature you provided.\"}"),
            Kind.ACCESS_DENIED, "InvalidSignatureException", "The request signature we calculated does not match the signature you provided."),
        new Case("forbidden without a type", new Answer(403, null, ""),
            Kind.ACCESS_DENIED, "", "HTTP 403"),
        new Case("throttled by type", new Answer(400, "ThrottlingException", "{\"message\":\"Rate exceeded\"}"),
            Kind.THROTTLED, "ThrottlingException", "Rate exceeded"),
        new Case("throttled by status", new Answer(429, null, "slow down"),
            Kind.THROTTLED, "", "slow down"),
        new Case("throttled by S3", new Answer(503, null, "<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>"),
            Kind.THROTTLED, "SlowDown", "Please reduce your request rate."),
        new Case("malformed token, S3", new Answer(400, null, "<Error><Code>InvalidToken</Code><Message>The provided token is malformed or otherwise not valid.</Message></Error>"),
            Kind.ACCESS_DENIED, "InvalidToken", "The provided token is malformed or otherwise not valid."),
        new Case("service failure", new Answer(503, "ServiceUnavailableException", "{\"message\":\"Service Unavailable\"}"),
            Kind.UNAVAILABLE, "ServiceUnavailableException", "Service Unavailable"),
        new Case("refused, escaped message", new Answer(400, "ValidationException", "{\"message\":\"1 validation error: \\\"voiceId\\\" failed\\nat \\u0027Nobody\\u0027\"}"),
            Kind.REFUSED, "ValidationException", "1 validation error: \"voiceId\" failed\nat 'Nobody'")
    );
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", this::refuse);
    server.start();
    try (var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build()) {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.getAddress().getPort())).timeout(Duration.ofSeconds(2)).build();
        for (var c : cases) {
            this.answer = c.answer();
            var failure = Failure.from(client.send(request, HttpResponse.BodyHandlers.ofByteArray()));
            assert failure.kind() == c.kind() && c.type().equals(failure.type()) && c.reason().equals(failure.reason())
                : "%s — expected %s, type '%s', reason '%s' but got %s, type '%s', reason '%s'"
                    .formatted(c.name(), c.kind(), c.type(), c.reason(), failure.kind(), failure.type(), failure.reason());
        }
    } finally {
        server.stop(0);
    }
    var unreached = Failure.unavailable(new ConnectException("Connection refused"));
    assert unreached.kind() == Kind.UNAVAILABLE && unreached.reason().contains("Connection refused")
        : "expected UNAVAILABLE with the cause but got %s: %s".formatted(unreached.kind(), unreached.reason());
}

void refuse(HttpExchange exchange) throws IOException {
    if (this.answer.typeHeader() != null) {
        exchange.getResponseHeaders().set("x-amzn-ErrorType", this.answer.typeHeader());
    }
    var bytes = this.answer.body().getBytes(StandardCharsets.UTF_8);
    exchange.sendResponseHeaders(this.answer.status(), bytes.length == 0 ? -1 : bytes.length);
    try (var out = exchange.getResponseBody()) {
        out.write(bytes);
    }
}
