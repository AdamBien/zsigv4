package airhacks;

import module java.base;
import module java.net.http;
import airhacks.zsigv4.ZSigV4;

/// Live check: asks AWS STS whose credentials the environment holds.
/// A printed ARN proves that AWS accepts a request signed by [ZSigV4].
public interface App {

    String VERSION = "2026-12-22.1";
    String SERVICE = "sts";
    String CALLER_IDENTITY = "Action=GetCallerIdentity&Version=2011-06-15";
    Pattern ARN = Pattern.compile("<Arn>([^<]*)</Arn>");
    Duration TIMEOUT = Duration.ofSeconds(10);

    static void main(String... args) {
        try {
            IO.println(callerArn(ZSigV4.fromEnvironment()));
        } catch (ZSigV4.Failure failure) {
            System.err.println("%s: %s".formatted(failure.kind(), failure.reason()));
            System.exit(1);
        }
    }

    static String callerArn(ZSigV4 access) {
        var headers = Map.of("Content-Type", "application/x-www-form-urlencoded; charset=utf-8");
        var request = access.request(SERVICE, "POST", access.endpoint(SERVICE), headers, CALLER_IDENTITY.getBytes(StandardCharsets.UTF_8))
                .timeout(TIMEOUT)
                .build();
        try (var client = HttpClient.newBuilder().connectTimeout(TIMEOUT).build()) {
            var response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
            if (response.statusCode() / 100 != 2) {
                throw ZSigV4.Failure.from(response);
            }
            var arn = ARN.matcher(new String(response.body(), StandardCharsets.UTF_8));
            return arn.find() ? arn.group(1) : "AWS STS answered without an ARN";
        } catch (IOException e) {
            throw ZSigV4.Failure.unavailable(e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw ZSigV4.Failure.unavailable(e);
        }
    }
}
