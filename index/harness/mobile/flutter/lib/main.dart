import 'dart:io';
import 'package:flutter/material.dart';

void main() {
  runApp(const MaterialApp(home: Scaffold(body: Center(child: Text('pq-index mobile')))));
}

Future<Map<String, Object>> runHttpsGet(String url, String caPath) async {
  final context = SecurityContext(withTrustedRoots: true);
  if (caPath.isNotEmpty) {
    context.setTrustedCertificates(caPath);
  }
  final client = HttpClient(context: context);
  var completed = false;
  var errorText = '';
  try {
    final request = await client.getUrl(Uri.parse(url));
    final response = await request.close();
    await response.drain<void>();
    completed = response.statusCode == 200;
  } catch (e) {
    errorText = e.toString();
  } finally {
    client.close(force: true);
  }
  return {
    'client': 'dart:io HttpClient',
    'completed': completed,
    'error': errorText,
    'library_version': Platform.version,
  };
}
