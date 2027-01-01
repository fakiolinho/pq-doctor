// One HTTPS GET using Dart's dart:io SecureSocket and the test CA.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

Future<void> main(List<String> args) async {
  final url = Uri.parse(args.isNotEmpty ? args[0] : 'https://subject:8443/cdn-cgi/trace');
  final caPath = Platform.environment['PQ_INDEX_CA'] ?? '/harness/tls/tls.crt';
  final context = SecurityContext(withTrustedRoots: false)
    ..setTrustedCertificates(caPath);
  final certPath = Platform.environment['PQ_CLIENT_CERT'];
  final keyPath = Platform.environment['PQ_CLIENT_KEY'];
  if (certPath != null && certPath.isNotEmpty && keyPath != null && keyPath.isNotEmpty) {
    context.useCertificateChain(certPath);
    context.usePrivateKey(keyPath);
  }
  final host = url.host;
  final port = url.hasPort ? url.port : 443;
  final path = url.path.isEmpty ? '/' : url.path;
  SecureSocket socket;
  try {
    socket = await SecureSocket.connect(host, port, context: context)
        .timeout(const Duration(seconds: 10));
  } catch (e) {
    stderr.writeln(e);
    exit(1);
  }
  final body = StringBuffer();
  final done = Completer<void>();
  final sub = socket.listen(
    (data) {
      body.write(utf8.decode(data, allowMalformed: true));
      if (body.toString().contains('kex=') && !done.isCompleted) {
        done.complete();
      }
    },
    onDone: () {
      if (!done.isCompleted) done.complete();
    },
    onError: (e) {
      if (!done.isCompleted) done.completeError(e);
    },
  );
  socket.write('GET $path HTTP/1.0\r\nHost: $host\r\nConnection: close\r\n\r\n');
  await socket.flush();
  try {
    await done.future.timeout(const Duration(seconds: 10));
  } catch (e) {
    stderr.writeln(e);
    await sub.cancel();
    socket.destroy();
    exit(1);
  }
  await sub.cancel();
  socket.destroy();
  final text = body.toString();
  if (!RegExp(r'^HTTP/\d\.\d 200').hasMatch(text) || !text.contains('kex=')) {
    stderr.writeln('unexpected response');
    exit(1);
  }
  stdout.write(text);
}
