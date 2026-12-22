import module jdk.httpserver;
import module java.net.http;
import airhacks.zsigv4.ZSigV4;

static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
Map<String, String> received = new ConcurrentHashMap<>();

/// What arrives at the service has to be what was signed: the host as the HTTP client sends it,
/// the method, the path, the query, the headers and the payload.
void main() throws Exception {
    var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", this::record);
    server.start();
    try (var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build()) {
        var access = ZSigV4.from(Map.of(
            "AWS_ACCESS_KEY_ID", "AKIDEXAMPLE",
            "AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "AWS_SESSION_TOKEN", "TOKEN",
            "AWS_ENDPOINT_URL_POLLY", "http://127.0.0.1:" + server.getAddress().getPort()));
        var address = URI.create(access.endpoint("polly") + "/v1/speech?b=" + ZSigV4.encoded("two words") + "&a=1");
        var headers = Map.of("Content-Type", "application/json");
        var payload = "{\"Text\":\"Hello\"}".getBytes(StandardCharsets.UTF_8);
        var response = client.send(access.request("polly", "POST", address, headers, payload).timeout(Duration.ofSeconds(2)).build(),
            HttpResponse.BodyHandlers.discarding());
        assert response.statusCode() == 200 : "expected the request to arrive but got " + response.statusCode();

        var expectedHost = "127.0.0.1:" + server.getAddress().getPort();
        assert expectedHost.equals(this.received.get("host")) : "expected host %s but got %s".formatted(expectedHost, this.received.get("host"));
        assert "TOKEN".equals(this.received.get("x-amz-security-token")) : "expected the session token but got " + this.received.get("x-amz-security-token");
        assert "application/json".equals(this.received.get("content-type")) : "expected the given header but got " + this.received.get("content-type");
        assert "{\"Text\":\"Hello\"}".equals(this.received.get("payload")) : "expected the payload but got " + this.received.get("payload");

        var sentAt = Instant.from(TIMESTAMP.parse(this.received.get("x-amz-date")));
        var addressAsReceived = URI.create("http://" + this.received.get("host") + this.received.get("path"));
        var resigned = access.headers("polly", this.received.get("method"), addressAsReceived, headers, this.received.get("payload").getBytes(StandardCharsets.UTF_8), sentAt);
        assert resigned.get("authorization").equals(this.received.get("authorization"))
            : "expected the received request to carry '%s' but got '%s'".formatted(resigned.get("authorization"), this.received.get("authorization"));
    } finally {
        server.stop(0);
    }
}

void record(HttpExchange exchange) throws IOException {
    this.received.put("method", exchange.getRequestMethod());
    this.received.put("path", exchange.getRequestURI().getRawPath() + "?" + exchange.getRequestURI().getRawQuery());
    this.received.put("payload", new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
    for (var name : List.of("host", "x-amz-date", "x-amz-security-token", "authorization", "content-type")) {
        this.received.put(name, exchange.getRequestHeaders().getFirst(name));
    }
    exchange.sendResponseHeaders(200, -1);
    exchange.close();
}
