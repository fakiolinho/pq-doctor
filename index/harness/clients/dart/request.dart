// One HTTPS GET using Dart's dart:io HttpClient and the test CA.
import 'dart:convert';
import 'dart:io';

Future<void> main(List<String> args) async {
  final url = args.isNotEmpty ? args[0] : 'https://subject:8443/cdn-cgi/trace';
  final caPath = Platform.environment['PQ_INDEX_CA'] ?? '/harness/tls/tls.crt';
  final context = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificates(caPath);
  final certPath = Platform.environment['PQ_CLIENT_CERT'];
  final keyPath = Platform.environment['PQ_CLIENT_KEY'];
  if (certPath != null && certPath.isNotEmpty && keyPath != null && keyPath.isNotEmpty) {
    context.useCertificateChain(certPath);
    context.usePrivateKey(keyPath);
  }
  final client = HttpClient(context: context);
  final request = await client.getUrl(Uri.parse(url));
  final response = await request.close();
  final body = await response.transform(utf8.decoder).join();
  client.close(force: true);
  if (response.statusCode != 200 || !RegExp(r'^kex=', multiLine: true).hasMatch(body)) {
    stderr.writeln('unexpected response ${response.statusCode}');
    exit(1);
  }
  stdout.write(body);
}
