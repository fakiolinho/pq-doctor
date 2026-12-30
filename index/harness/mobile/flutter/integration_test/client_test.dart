import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:pq_index_mobile/main.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('dart:io HttpClient default', (tester) async {
    final env = Platform.environment;
    final url = env['PQ_INDEX_URL'] ?? 'https://10.0.2.2:8443/cdn-cgi/trace';
    final ca = env['PQ_INDEX_CA_PATH'] ?? '';
    final result = await runHttpsGet(url, ca);
    print('PQ_INDEX_RESULT=${jsonEncode(result)}');
  });
}
