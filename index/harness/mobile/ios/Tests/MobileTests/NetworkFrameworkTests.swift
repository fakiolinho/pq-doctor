import XCTest
import Security
import Network
final class NetworkFrameworkTests: XCTestCase {
    func testNWConnectionDefault() {
        let env = ProcessInfo.processInfo.environment
        let host = env["PQ_INDEX_HOST"] ?? "localhost"
        let caData = (env["PQ_INDEX_CA_PATH"]).flatMap { try? Data(contentsOf: URL(fileURLWithPath: $0)) }
        let tls = NWProtocolTLS.Options()
        let params = NWParameters(tls: tls)
        if let caData {
            sec_protocol_options_set_verify_block(tls.securityProtocolOptions, { _, trust, complete in
                let secTrust = sec_trust_copy_ref(trust).takeRetainedValue()
                if let cert = SecCertificateCreateWithData(nil, caData as CFData) {
                    SecTrustSetAnchorCertificates(secTrust, [cert] as CFArray)
                    SecTrustSetAnchorCertificatesOnly(secTrust, true)
                }
                var error: CFError?
                complete(SecTrustEvaluateWithError(secTrust, &error))
            }, DispatchQueue.global())
        }
        let connection = NWConnection(host: NWEndpoint.Host(host), port: 8443, using: params)
        let sem = DispatchSemaphore(value: 0); var completed = false; var errorText = ""
        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: "GET /cdn-cgi/trace HTTP/1.1\r\nHost: \(host)\r\nConnection: close\r\n\r\n".data(using: .utf8), completion: .contentProcessed { _ in completed = true; sem.signal() })
            case .failed(let error):
                errorText = "\(error)"; sem.signal()
            default: break
            }
        }
        connection.start(queue: .global())
        _ = sem.wait(timeout: .now() + 30)
        print("PQ_INDEX_RESULT={\"client\":\"Network.framework\",\"completed\":\(completed),\"error\":\"\(errorText.replacingOccurrences(of: "\"", with: "'"))\",\"library_version\":\"iOS\"}")
        connection.cancel()
    }
}
