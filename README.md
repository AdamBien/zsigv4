# zsigv4
zsigv4 signs AWS requests with Signature Version 4 in plain Java 25, without the AWS SDK. One source file to copy into a zero-dependency CLI or script: it reads credentials and region from the environment, returns the signing headers for java.net.http and classifies AWS failures. Tested against the signing example AWS publishes.
