package airhacks.zsigv4;

import module java.base;
import module java.net.http;

/// The AWS access found in the environment. Signs a request to an AWS service with
/// [AWS Signature Version 4](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv.html)
/// and classifies the answer of a service that refuses a request.
///
/// Copy this file into a project; it needs nothing but the JDK.
/// Not covered: presigned URLs, Signature Version 4A, removal of dot segments from a path.
public class ZSigV4 {

    public static final String KEY_ID = "AWS_ACCESS_KEY_ID";
    public static final String SECRET_KEY = "AWS_SECRET_ACCESS_KEY";
    public static final String SESSION_TOKEN = "AWS_SESSION_TOKEN";
    public static final String REGION = "AWS_REGION";
    public static final String DEFAULT_REGION = "AWS_DEFAULT_REGION";
    public static final String ENDPOINT = "AWS_ENDPOINT_URL";
    static final String BUILT_IN_REGION = "us-east-1";
    static final String ALGORITHM = "AWS4-HMAC-SHA256";
    static final String HMAC = "HmacSHA256";
    static final String S3 = "s3";
    static final String TERMINATOR = "aws4_request";
    static final String HOST_HEADER = "host";
    static final String DATE_HEADER = "x-amz-date";
    static final String PAYLOAD_HASH_HEADER = "x-amz-content-sha256";
    static final String TOKEN_HEADER = "x-amz-security-token";
    static final String AUTHORIZATION_HEADER = "authorization";
    static final DateTimeFormatter TIMESTAMP = DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss'Z'").withZone(ZoneOffset.UTC);
    static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("yyyyMMdd").withZone(ZoneOffset.UTC);

    private Map<String, String> environment;

    ZSigV4(Map<String, String> environment) {
        this.environment = environment;
    }

    public static ZSigV4 fromEnvironment() {
        return from(System.getenv());
    }

    public static ZSigV4 from(Map<String, String> environment) {
        return new ZSigV4(Map.copyOf(environment));
    }

    /// The names of the environment variables without which no request can be signed.
    public List<String> missingParts() {
        return Stream.of(KEY_ID, SECRET_KEY)
                .filter(this::isMissing)
                .toList();
    }

    boolean isMissing(String variable) {
        return this.environment.getOrDefault(variable, "").isBlank();
    }

    public String region() {
        return this.environment.getOrDefault(REGION, this.environment.getOrDefault(DEFAULT_REGION, BUILT_IN_REGION));
    }

    /// The address of a service, by the name that starts its host: `polly`, `bedrock-runtime`.
    /// `AWS_ENDPOINT_URL_<NAME>` replaces it, then `AWS_ENDPOINT_URL`.
    public URI endpoint(String name) {
        var own = ENDPOINT + "_" + name.toUpperCase(Locale.ROOT).replace('-', '_');
        var regional = "https://%s.%s.amazonaws.com".formatted(name, region());
        return URI.create(this.environment.getOrDefault(own, this.environment.getOrDefault(ENDPOINT, regional)));
    }

    /// A request to the address, signed for the service now and ready for a timeout and `build()`.
    /// The given headers are sent and signed.
    public HttpRequest.Builder request(String service, String method, URI address, Map<String, String> headers, byte[] payload) {
        var sent = new LinkedHashMap<>(headers);
        sent.putAll(headers(service, method, address, headers, payload, Instant.now()));
        return HttpRequest.newBuilder(address)
                .method(method, payload.length == 0 ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofByteArray(payload))
                .headers(flattened(sent));
    }

    /// The headers to add to a request so that the service accepts it: date, session token, authorization,
    /// for Amazon S3 also the hash of the payload.
    /// The given headers and the host are signed with them; the HTTP client sets the host itself.
    /// Fails with [Failure.Kind#ACCESS_MISSING] when the environment holds no credentials.
    public Map<String, String> headers(String service, String method, URI address, Map<String, String> headers, byte[] payload, Instant now) {
        var missingParts = missingParts();
        if (!missingParts.isEmpty()) {
            throw Failure.accessMissing(missingParts);
        }
        var sent = URI.create(address.toASCIIString());
        var timestamp = TIMESTAMP.format(now);
        var day = DAY.format(now);
        var signed = headers.entrySet().stream()
                .collect(Collectors.toMap(ZSigV4::lowerCaseName, Map.Entry::getValue, (first, last) -> last, TreeMap::new));
        signed.put(HOST_HEADER, host(sent));
        signed.put(DATE_HEADER, timestamp);
        if (!isMissing(SESSION_TOKEN)) {
            signed.put(TOKEN_HEADER, this.environment.get(SESSION_TOKEN));
        }
        var payloadHash = hex(sha256(payload));
        if (S3.equals(service)) {
            signed.put(PAYLOAD_HASH_HEADER, payloadHash);
        }
        var signedNames = String.join(";", signed.keySet());
        var canonicalRequest = String.join("\n", method, canonicalPath(service, sent), canonicalQuery(sent),
                canonicalHeaders(signed), signedNames, payloadHash);
        var scope = String.join("/", day, region(), service, TERMINATOR);
        var stringToSign = String.join("\n", ALGORITHM, timestamp, scope, hex(sha256(bytes(canonicalRequest))));
        var signature = hex(hmac(signingKey(day, service), stringToSign));
        var added = new TreeMap<String, String>();
        added.put(DATE_HEADER, timestamp);
        if (signed.containsKey(TOKEN_HEADER)) {
            added.put(TOKEN_HEADER, signed.get(TOKEN_HEADER));
        }
        if (S3.equals(service)) {
            added.put(PAYLOAD_HASH_HEADER, payloadHash);
        }
        added.put(AUTHORIZATION_HEADER, "%s Credential=%s/%s, SignedHeaders=%s, Signature=%s"
                .formatted(ALGORITHM, this.environment.get(KEY_ID), scope, signedNames, signature));
        return added;
    }

    /// A name or a value for a query, encoded the only way AWS signs it: RFC 3986.
    public static String encoded(String text) {
        return URLEncoder.encode(text, StandardCharsets.UTF_8)
                .replace("+", "%20")
                .replace("*", "%2A")
                .replace("%7E", "~");
    }

    static String lowerCaseName(Map.Entry<String, String> header) {
        return header.getKey().toLowerCase(Locale.ROOT);
    }

    static String host(URI address) {
        return address.getPort() < 0 ? address.getHost() : address.getHost() + ":" + address.getPort();
    }

    /// AWS encodes every segment of the path as it is sent once more, except for Amazon S3.
    static String canonicalPath(String service, URI address) {
        var path = address.getRawPath();
        if (path == null || path.isEmpty()) {
            return "/";
        }
        if (S3.equals(service)) {
            return path;
        }
        return Stream.of(path.split("/", -1))
                .map(ZSigV4::encoded)
                .collect(Collectors.joining("/"));
    }

    /// The query as it is sent, ordered by name, then by value.
    static String canonicalQuery(URI address) {
        var query = address.getRawQuery();
        if (query == null || query.isEmpty()) {
            return "";
        }
        return Stream.of(query.split("&"))
                .map(parameter -> parameter.split("=", 2))
                .sorted(Comparator.<String[], String>comparing(parameter -> parameter[0]).thenComparing(ZSigV4::value))
                .map(parameter -> parameter[0] + "=" + value(parameter))
                .collect(Collectors.joining("&"));
    }

    static String value(String[] parameter) {
        return parameter.length > 1 ? parameter[1] : "";
    }

    static String canonicalHeaders(SortedMap<String, String> headers) {
        return headers.entrySet().stream()
                .map(header -> header.getKey() + ":" + header.getValue().strip().replaceAll("\\s+", " ") + "\n")
                .collect(Collectors.joining());
    }

    static String[] flattened(Map<String, String> headers) {
        return headers.entrySet().stream()
                .flatMap(header -> Stream.of(header.getKey(), header.getValue()))
                .toArray(String[]::new);
    }

    private byte[] signingKey(String day, String service) {
        var dayKey = hmac(bytes("AWS4" + this.environment.get(SECRET_KEY)), day);
        var regionKey = hmac(dayKey, region());
        var serviceKey = hmac(regionKey, service);
        return hmac(serviceKey, TERMINATOR);
    }

    static byte[] hmac(byte[] key, String message) {
        try {
            var mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(key, HMAC));
            return mac.doFinal(bytes(message));
        } catch (NoSuchAlgorithmException | InvalidKeyException e) {
            throw new IllegalStateException("cannot sign the request", e);
        }
    }

    static byte[] sha256(byte[] content) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(content);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("cannot sign the request", e);
        }
    }

    static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    static String hex(byte[] content) {
        return HexFormat.of().formatHex(content);
    }

    /// A request that AWS did not answer with success, classified with the reason AWS gave.
    @SuppressWarnings("serial")
    public static class Failure extends RuntimeException {

        public enum Kind {
            ACCESS_MISSING, ACCESS_EXPIRED, ACCESS_DENIED, THROTTLED, UNAVAILABLE, REFUSED
        }

        static final String ERROR_TYPE_HEADER = "x-amzn-errortype";
        static final Set<String> EXPIRED_TYPES = Set.of("ExpiredTokenException", "ExpiredToken");
        static final Set<String> DENIED_TYPES = Set.of("AccessDeniedException", "AccessDenied", "UnrecognizedClientException",
                "InvalidSignatureException", "SignatureDoesNotMatch", "InvalidClientTokenId", "InvalidToken", "IncompleteSignature",
                "IncompleteSignatureException", "MissingAuthenticationToken", "MissingAuthenticationTokenException",
                "UnauthorizedException", "UnauthorizedOperation", "AuthFailure");
        static final Set<String> THROTTLED_TYPES = Set.of("ThrottlingException", "Throttling", "ThrottledException",
                "TooManyRequestsException", "RequestLimitExceeded", "SlowDown");
        static final Pattern JSON_TYPE = Pattern.compile("\"(?:__type|code|Code)\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        static final Pattern JSON_MESSAGE = Pattern.compile("\"[mM]essage\"\\s*:\\s*\"((?:\\\\.|[^\"\\\\])*)\"");
        static final Pattern XML_TYPE = Pattern.compile("<Code>([^<]*)</Code>");
        static final Pattern XML_MESSAGE = Pattern.compile("<Message>([^<]*)</Message>");
        static final Pattern JSON_ESCAPE = Pattern.compile("\\\\(u[0-9a-fA-F]{4}|.)");
        static final int TOO_MANY_REQUESTS = 429;
        static final int SERVER_ERROR = 500;

        Kind kind;
        String type;
        String reason;

        Failure(Kind kind, String type, String reason, Throwable cause) {
            super(reason, cause);
            this.kind = kind;
            this.type = type;
            this.reason = reason;
        }

        public Kind kind() {
            return this.kind;
        }

        /// The name AWS gives the error, such as `ThrottlingException`; empty when AWS names none.
        public String type() {
            return this.type;
        }

        public String reason() {
            return this.reason;
        }

        /// The service was not reached at all.
        public static Failure unavailable(Exception cause) {
            return new Failure(Kind.UNAVAILABLE, "", String.valueOf(cause), cause);
        }

        public static Failure from(HttpResponse<byte[]> response) {
            var body = new String(response.body(), StandardCharsets.UTF_8);
            var type = type(response, body);
            return new Failure(kind(response.statusCode(), type), type, reason(body, response.statusCode()), null);
        }

        static Failure accessMissing(List<String> missingParts) {
            return new Failure(Kind.ACCESS_MISSING, "", String.join(", ", missingParts) + " not set in the environment", null);
        }

        static Kind kind(int status, String type) {
            if (EXPIRED_TYPES.contains(type)) {
                return Kind.ACCESS_EXPIRED;
            }
            if (DENIED_TYPES.contains(type)) {
                return Kind.ACCESS_DENIED;
            }
            if (THROTTLED_TYPES.contains(type) || status == TOO_MANY_REQUESTS) {
                return Kind.THROTTLED;
            }
            if (status >= SERVER_ERROR) {
                return Kind.UNAVAILABLE;
            }
            return status == 401 || status == 403 ? Kind.ACCESS_DENIED : Kind.REFUSED;
        }

        /// AWS names the error in a header, in the JSON body or in the XML body, depending on the service.
        static String type(HttpResponse<byte[]> response, String body) {
            var named = response.headers().firstValue(ERROR_TYPE_HEADER)
                    .or(() -> first(JSON_TYPE, body))
                    .or(() -> first(XML_TYPE, body))
                    .orElse("");
            return bareType(named);
        }

        /// `com.amazon.coral.service#ExpiredTokenException:http://…` names `ExpiredTokenException`.
        static String bareType(String type) {
            var qualifier = type.indexOf(':');
            var bare = qualifier < 0 ? type : type.substring(0, qualifier);
            return bare.substring(bare.lastIndexOf('#') + 1);
        }

        static String reason(String body, int status) {
            return first(JSON_MESSAGE, body)
                    .map(Failure::unescaped)
                    .or(() -> first(XML_MESSAGE, body))
                    .orElse(body.isBlank() ? "HTTP " + status : body.strip());
        }

        static Optional<String> first(Pattern pattern, String body) {
            var matcher = pattern.matcher(body);
            return matcher.find() ? Optional.of(matcher.group(1)) : Optional.empty();
        }

        static String unescaped(String json) {
            return JSON_ESCAPE.matcher(json).replaceAll(escape -> Matcher.quoteReplacement(unescapedCharacter(escape.group(1))));
        }

        static String unescapedCharacter(String escape) {
            return switch (escape.charAt(0)) {
                case 'u' -> String.valueOf((char) Integer.parseInt(escape.substring(1), 16));
                case 'n' -> "\n";
                case 't' -> "\t";
                case 'r' -> "\r";
                case 'b' -> "\b";
                case 'f' -> "\f";
                default -> escape;
            };
        }
    }
}
