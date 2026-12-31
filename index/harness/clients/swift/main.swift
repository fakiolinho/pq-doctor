import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

let arguments = CommandLine.arguments
let urlString = arguments.count > 1 ? arguments[1] : "https://subject:8443/cdn-cgi/trace"
guard let url = URL(string: urlString) else { exit(2) }
let sem = DispatchSemaphore(value: 0)
var completed = false
let task = URLSession.shared.dataTask(with: url) { data, response, error in
    if let http = response as? HTTPURLResponse, http.statusCode == 200,
       let data = data, let body = String(data: data, encoding: .utf8),
       body.contains("kex=") {
        completed = true
        print(body)
    } else {
        if let error = error { fputs("swift URLSession error: \(error)\n", stderr) }
    }
    sem.signal()
}
task.resume()
_ = sem.wait(timeout: .now() + 20)
exit(completed ? 0 : 1)
