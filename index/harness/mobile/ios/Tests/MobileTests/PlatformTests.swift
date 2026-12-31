import XCTest
import Security
final class PlatformTests: XCTestCase, URLSessionDelegate {
    var expectedCA: SecCertificate?
    func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust, let ca = expectedCA else {
            completionHandler(.performDefaultHandling, nil); return
        }
        SecTrustSetAnchorCertificates(trust, [ca] as CFArray)
        SecTrustSetAnchorCertificatesOnly(trust, true)
        var error: CFError?
        let ok = SecTrustEvaluateWithError(trust, &error)
        completionHandler(ok ? .useCredential : .cancelAuthenticationChallenge, ok ? URLCredential(trust: trust) : nil)
    }
    func testPlatformURLSession() {
        let env = ProcessInfo.processInfo.environment
        let url = URL(string: env["PQ_INDEX_URL"] ?? "https://127.0.0.1:8443/cdn-cgi/trace")!
        if let path = env["PQ_INDEX_CA_PATH"], let data = try? Data(contentsOf: URL(fileURLWithPath: path)), let cert = SecCertificateCreateWithData(nil, data as CFData) { expectedCA = cert }
        let sem = DispatchSemaphore(value: 0); var completed = false; var errorText = ""
        let session = URLSession(configuration: .default, delegate: self, delegateQueue: nil)
        session.dataTask(with: url) { _, response, error in
            completed = (response as? HTTPURLResponse)?.statusCode == 200
            errorText = error?.localizedDescription ?? ""
            sem.signal()
        }.resume()
        _ = sem.wait(timeout: .now() + 30)
        let safeError = errorText.replacingOccurrences(of: "\"", with: "'")
        print("PQ_INDEX_RESULT={\"client\":\"URLSession\",\"completed\":\(completed),\"error\":\"\(safeError)\",\"library_version\":\"iOS\"}")
    }
}
