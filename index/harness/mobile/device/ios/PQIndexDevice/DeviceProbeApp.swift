import SwiftUI
import Security

@main
struct DeviceProbeApp: App {
    @State private var status = "Not run"
    var body: some Scene {
        WindowGroup {
            VStack(spacing: 16) {
                Text("Post-Quantum Index device check").font(.headline)
                Text(status).multilineTextAlignment(.center).padding()
                Button("Run HTTPS GET") { run() }
            }.padding()
        }
    }

    func run() {
        let args = ProcessInfo.processInfo.arguments
        let urlString = args.first(where: { $0.hasPrefix("-PQ_INDEX_URL=") })?.replacingOccurrences(of: "-PQ_INDEX_URL=", with: "")
            ?? (args.firstIndex(of: "-PQ_INDEX_URL").flatMap { args.indices.contains($0 + 1) ? args[$0 + 1] : nil })
            ?? "https://127.0.0.1:8443/cdn-cgi/trace"
        guard let url = URL(string: urlString) else { status = "Bad URL"; return }
        status = "Connecting to \(urlString)"
        URLSession.shared.dataTask(with: url) { data, response, error in
            DispatchQueue.main.async {
                if let error = error {
                    status = "Error: \(error.localizedDescription)"
                } else {
                    let code = (response as? HTTPURLResponse)?.statusCode ?? 0
                    let body = String(data: data ?? Data(), encoding: .utf8) ?? ""
                    status = "HTTP \(code)\n\(body)"
                    print("PQ_DEVICE_RESULT={\"completed\":\(code == 200),\"status\":\(code),\"url\":\"\(urlString)\"}")
                }
            }
        }.resume()
    }
}
