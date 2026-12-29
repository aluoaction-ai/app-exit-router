import Foundation
import Network

extension Relay {
    // Internal listeners use a fresh password. Never pass client credentials through.
    // Every outbound write to the internal target re-checks active state, route version, and line lease.
    func handshake(_ id: UUID, _ a: NWConnection, _ b: NWConnection, _ password: String, listenerID: UUID, line: Int, routeVersion: UInt64) {
        let user = "router"
        func fail() { finish(id) }
        func stillValid() -> Bool { handshakeAllowedOnQueue(id, listenerID: listenerID, line: line, routeVersion: routeVersion) }
        func read(_ c: NWConnection, _ n: Int, _ done: @escaping (Data) -> Void) {
            guard stillValid() else { fail(); return }
            c.receive(minimumIncompleteLength: n, maximumLength: n) { data, _, _, err in
                guard err == nil, let data = data, data.count == n, stillValid() else { fail(); return }
                done(Data(data))
            }
        }
        func send(_ c: NWConnection, _ data: Data, _ done: @escaping () -> Void) {
            guard stillValid() else { fail(); return }
            c.send(content: data, completion: .contentProcessed { e in
                if e == nil && stillValid() { done() } else { fail() }
            })
        }
        func start() {
            guard stillValid() else { fail(); return }
            self.begin(id, a, b, socks: true)
        }
        func http(_ prefix: Data, _ complete: Bool = false) {
            guard stillValid(), prefix.count <= 65536 else { fail(); return }
            if let r = prefix.range(of: Data([13, 10, 13, 10])) {
                let header = Data(prefix[..<r.lowerBound])
                guard let headerLine = header.range(of: Data([13, 10])),
                      let request = String(data: header[..<headerLine.lowerBound], encoding: .ascii),
                      request.hasSuffix(" HTTP/1.1") || request.hasSuffix(" HTTP/1.0")
                else { fail(); return }
                let pieces = request.split(separator: " ")
                guard pieces.count == 3 else { fail(); return }
                let target = String(pieces[1])
                let uri = URLComponents(string: pieces[0] == "CONNECT" ? "https://" + target : target)
                guard let host = uri?.host, !host.contains(":"), !host.contains("[") else { fail(); return }
                let token = Data((user + ":" + password).utf8).base64EncodedString()
                var data = Data((request + "\r\nProxy-Authorization: Basic " + token + "\r\n").utf8)
                for field in header[headerLine.upperBound...].split(separator: 10) {
                    let name = String(decoding: field.prefix(while: { $0 != 58 }), as: UTF8.self)
                        .trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                    if ["proxy-authorization", "proxy-connection", "connection"].contains(name) { continue }
                    data.append(contentsOf: field)
                    if field.last != 13 { data.append(13) }
                    data.append(10)
                }
                if !request.hasPrefix("CONNECT ") {
                    data.append(Data("Connection: close\r\nProxy-Connection: close\r\n".utf8))
                }
                data.append(Data([13, 10]))
                data.append(prefix[r.upperBound...])
                send(b, data) { self.begin(id, a, b, http: !request.hasPrefix("CONNECT "), complete: complete) }
            } else {
                a.receive(minimumIncompleteLength: 1, maximumLength: 16384) { d, _, end, e in
                    guard e == nil, let d = d, !d.isEmpty, stillValid() else { fail(); return }
                    http(prefix + d, end)
                }
            }
        }
        read(a, 1) { first in
            if first.first != 5 { http(first); return }
            read(a, 1) { count in
                guard let size = count.first, size > 0 else { fail(); return }
                read(a, Int(size)) { methods in
                    guard methods.contains(0) else { fail(); return }
                    send(b, Data([5, 1, 2])) {
                        read(b, 2) { choice in
                            guard choice == Data([5, 2]) else { fail(); return }
                            var auth = Data([1, UInt8(user.utf8.count)])
                            auth.append(Data(user.utf8))
                            auth.append(UInt8(password.utf8.count))
                            auth.append(Data(password.utf8))
                            send(b, auth) {
                                read(b, 2) { result in
                                    guard result == Data([1, 0]) else { fail(); return }
                                    send(a, Data([5, 0])) {
                                        read(a, 4) { command in
                                            guard command.prefix(3) == Data([5, 1, 0]) else { fail(); return }
                                            switch command[3] {
                                            case 1: send(b, command, start)
                                            case 3:
                                                read(a, 1) { length in
                                                    guard length[0] > 0 else { fail(); return }
                                                    read(a, Int(length[0])) { domain in
                                                        guard !domain.contains(58), !domain.contains(91) else { fail(); return }
                                                        send(b, command + length + domain, start)
                                                    }
                                                }
                                            default: fail()
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
