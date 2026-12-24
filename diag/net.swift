import Foundation
import Network
let mode = CommandLine.arguments[1], host = CommandLine.arguments[2]
let sem = DispatchSemaphore(value: 0)
var out = "timeout"
if mode == "urlsession" {
  let c = URLSessionConfiguration.ephemeral; c.timeoutIntervalForRequest = 10
  URLSession(configuration: c).dataTask(with: URL(string: "https://\(host)/")!) { _, r, e in
    out = (r as? HTTPURLResponse).map { "http \($0.statusCode)" } ?? "error \(e!.localizedDescription)"; sem.signal() }.resume()
} else {
  let p: NWParameters = mode == "nwudp" ? .udp : .tls
  let c = NWConnection(host: .init(host), port: 443, using: p)
  c.stateUpdateHandler = { s in
    switch s {
    case .ready:
      if mode == "nwudp" { c.send(content: Data(repeating: 1, count: 40), completion: .contentProcessed { e in out = "sent \(String(describing: e))"; DispatchQueue.global().asyncAfter(deadline: .now()+1) { sem.signal() } }) }
      else { out = "ready"; sem.signal() }
    case .failed(let e): out = "failed \(e)"; sem.signal()
    case .waiting(let e): out = "waiting \(e)"
    default: break }
  }
  c.start(queue: .global())
}
_ = sem.wait(timeout: .now() + 12)
print(mode, out)
