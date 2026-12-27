import module jdk.httpserver;
import module java.net.http;
import airhacks.zsigv4.ZSigV4;

static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
static final String PATH = "/bucket/reports/my%20file%2B%C3%BC.txt";
static final String HELLO_SHA256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824";
Map<String, String> received = new ConcurrentHashMap<>();

/// S3 compares the signature with the path and the payload hash it receives:
/// the encoded key has to arrive as it was signed, together with `x-amz-content-sha256`.
void main() throws Exception {
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", this::record);
    server.start();
    try (var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build()) {
        var access = ZSigV4.from(Map.of(
            "AWS_ACCESS_KEY_ID", "AKIDEXAMPLE",
            "AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "AWS_ENDPOINT_URL_S3", "http://127.0.0.1:" + server.getAddress().getPort()));
        var address = URI.create(access.endpoint("s3") + "/bucket/reports/" + ZSigV4.encoded("my file+ü.txt"));
        var headers = Map.of("If-None-Match", "*");
        var payload = "hello".getBytes(StandardCharsets.UTF_8);
        var response = client.send(access.request("s3", "PUT", address, headers, payload).timeout(Duration.ofSeconds(2)).build(),
            HttpResponse.BodyHandlers.discarding());
        assert response.statusCode() == 200 : "expected the request to arrive but got " + response.statusCode();

        assert PATH.equals(this.received.get("path")) : "expected path %s but got %s".formatted(PATH, this.received.get("path"));
        assert HELLO_SHA256.equals(this.received.get("x-amz-content-sha256"))
            : "expected payload hash %s but got %s".formatted(HELLO_SHA256, this.received.get("x-amz-content-sha256"));
        assert "*".equals(this.received.get("if-none-match")) : "expected the given header but got " + this.received.get("if-none-match");

        var sentAt = Instant.from(TIMESTAMP.parse(this.received.get("x-amz-date")));
        var resigned = access.headers("s3", "PUT", address, headers, payload, sentAt);
        assert resigned.get("authorization").equals(this.received.get("authorization"))
            : "expected the received request to carry '%s' but got '%s'".formatted(resigned.get("authorization"), this.received.get("authorization"));
    } finally {
        server.stop(0);
    }
}

void record(HttpExchange exchange) throws IOException {
    this.received.put("path", exchange.getRequestURI().getRawPath());
    exchange.getRequestHeaders().forEach((name, values) -> this.received.put(name.toLowerCase(Locale.ROOT), values.getFirst()));
    exchange.sendResponseHeaders(200, -1);
    exchange.close();
}
