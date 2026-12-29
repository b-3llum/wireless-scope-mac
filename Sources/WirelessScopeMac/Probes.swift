import Foundation

// Live L3/L7 probe engine — Swift port of the egui app's probes.rs. Ordinary
// client traffic only (DNS, ping, HTTPS); nothing transmits raw frames.

struct ProbeConfig {
    var wanAnchor = "1.1.1.1"
    var controlDomain = "www.wikipedia.org"
    var pinnedHost = "example.com"
}

enum Probes {
    // MARK: shell helpers

    private static func run(_ cmd: String, _ args: [String]) -> String? {
        let (code, out) = runCode(cmd, args)
        return code == 0 ? out : nil
    }

    private static func runCode(_ cmd: String, _ args: [String]) -> (Int32, String) {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        p.arguments = [cmd] + args
        let pipe = Pipe()
        p.standardOutput = pipe
        p.standardError = Pipe()
        do {
            try p.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return (p.terminationStatus, String(decoding: data, as: UTF8.self))
        } catch {
            return (1000, "")
        }
    }

    static func isPrivateV4(_ ip: String) -> Bool {
        let o = ip.split(separator: ".").compactMap { Int($0) }
        guard o.count == 4 else { return false }
        switch (o[0], o[1]) {
        case (10, _), (127, _), (0, _): return true
        case (169, 254): return true
        case (192, 168): return true
        case (172, let b) where (16...31).contains(b): return true
        case (100, let b) where (64...127).contains(b): return true
        default: return false
        }
    }

    // MARK: sub-probes

    private static func gatewayIp() -> String? {
        guard let out = run("route", ["-n", "get", "default"]) else { return nil }
        for line in out.split(separator: "\n") {
            let l = line.trimmingCharacters(in: .whitespaces)
            if l.hasPrefix("gateway:") {
                return String(l.dropFirst("gateway:".count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    private static func gatewayMac(_ gw: String) -> String? {
        guard let out = run("arp", ["-n", gw]) else { return nil }
        for tok in out.split(whereSeparator: { $0 == " " || $0 == "\n" }) {
            if tok.filter({ $0 == ":" }).count == 5 && tok.count >= 11 {
                return tok.lowercased()
            }
        }
        return nil
    }

    private static func dhcpDns() -> [String] {
        guard let out = run("scutil", ["--dns"]) else { return [] }
        var v: [String] = []
        for line in out.split(separator: "\n") {
            let l = line.trimmingCharacters(in: .whitespaces)
            if let r = l.range(of: "nameserver[") {
                let after = l[r.upperBound...]
                if let close = after.firstIndex(of: "]") {
                    let ip = after[after.index(after: close)...]
                        .trimmingCharacters(in: CharacterSet(charactersIn: " :"))
                    if !ip.isEmpty && !v.contains(ip) { v.append(ip) }
                }
            }
        }
        return Array(v.prefix(4))
    }

    private static func leadingPrivateHops(_ anchor: String) -> Int? {
        guard let out = run("traceroute", ["-n", "-w", "1", "-q", "1", "-m", "8", anchor]) else { return nil }
        var hops = 0
        for line in out.split(separator: "\n") {
            let toks = line.split(separator: " ", omittingEmptySubsequences: true)
            guard let first = toks.first, Int(first) != nil else { continue }
            let ip = toks.count > 1 ? String(toks[1]) : "*"
            if ip == "*" { break }
            if isPrivateV4(ip) { hops += 1 } else { break }
        }
        return hops
    }

    private static func pingRtt(_ host: String) -> (Double?, Double?) {
        guard let out = run("ping", ["-c", "5", "-t", "6", host]) else { return (nil, nil) }
        for line in out.split(separator: "\n") where line.contains("min/avg/max") {
            if let eq = line.firstIndex(of: "=") {
                let nums = line[line.index(after: eq)...]
                    .split(whereSeparator: { $0 == "/" || $0 == " " })
                    .compactMap { Double($0) }
                if nums.count >= 4 { return (nums[1], nums[3]) }
            }
        }
        return (nil, nil)
    }

    private static func resolveLocal(_ name: String) -> [String] {
        if let out = run("dig", ["+short", "+time=2", "+tries=1", "A", name]) {
            return out.split(separator: "\n")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { $0.split(separator: ".").count == 4 }
        }
        return []
    }

    private static func dnsChecks(_ control: String) -> (Bool?, Bool?) {
        let local = resolveLocal(control)
        let hijack: Bool? = local.isEmpty ? nil : local.contains { isPrivateV4($0) }
        let wild = resolveLocal("nx-\(ProcessInfo.processInfo.processIdentifier).invalid")
        return (hijack, !wild.isEmpty)
    }

    // MARK: URLSession probes

    private static func httpGet(_ urlStr: String, timeout: TimeInterval) async -> (Int, String)? {
        guard let url = URL(string: urlStr) else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = timeout
        req.setValue("wireless-scope", forHTTPHeaderField: "User-Agent")
        do {
            let (data, resp) = try await URLSession.shared.data(for: req)
            let code = (resp as? HTTPURLResponse)?.statusCode ?? 0
            return (code, String(decoding: data, as: UTF8.self))
        } catch {
            return nil
        }
    }

    private static func publicIpAsn() async -> (String?, String?) {
        guard let (_, body) = await httpGet("https://ipinfo.io/json", timeout: 8),
              let data = body.data(using: .utf8),
              let j = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else { return (nil, nil) }
        return (j["ip"] as? String, j["org"] as? String)
    }

    private static func captivePortal() async -> Bool? {
        guard let (code, body) = await httpGet("http://captive.apple.com/hotspot-detect.html", timeout: 6)
        else { return nil }
        return !(code == 200 && body.contains("Success"))
    }

    /// TLS validation to a pinned host. A cert that fails public-root
    /// validation surfaces as a URLError (cert chain) → on-path TLS = MITM.
    private static func tlsMitm(_ host: String) async -> Bool? {
        guard let url = URL(string: "https://\(host)/") else { return nil }
        var req = URLRequest(url: url)
        req.timeoutInterval = 8
        do {
            _ = try await URLSession.shared.data(for: req)
            return false
        } catch let e as URLError {
            switch e.code {
            case .serverCertificateUntrusted, .serverCertificateHasBadDate,
                 .serverCertificateHasUnknownRoot, .serverCertificateNotYetValid,
                 .secureConnectionFailed, .clientCertificateRejected:
                return true
            default:
                return nil
            }
        } catch {
            return nil
        }
    }

    // MARK: orchestration

    static func collect(_ cfg: ProbeConfig = ProbeConfig()) async -> (ProbeFeatures, [String]) {
        var f = ProbeFeatures()
        var log: [String] = []

        f.gatewayIp = gatewayIp()
        log.append("gateway: \(f.gatewayIp ?? "?")")
        if let gw = f.gatewayIp {
            let (r, _) = pingRtt(gw)
            f.rttGatewayMs = r
            f.gatewayMac = gatewayMac(gw)
            log.append("gateway mac: \(f.gatewayMac ?? "?") · rtt \(fmt(r)) ms")
        }

        f.dhcpDns = dhcpDns()
        log.append("dns servers: \(f.dhcpDns.joined(separator: ", "))")

        let (ip, org) = await publicIpAsn()
        f.publicIp = ip; f.publicAsnOrg = org
        log.append("egress: \(ip ?? "?") · \(org ?? "?")")

        f.wanHops = leadingPrivateHops(cfg.wanAnchor)
        log.append("private hops to \(cfg.wanAnchor): \(f.wanHops.map(String.init) ?? "?")")

        let (rw, jw) = pingRtt(cfg.wanAnchor)
        f.rttWanMs = rw; f.rttWanJitterMs = jw
        log.append("wan rtt: \(fmt(rw)) ms · jitter \(fmt(jw)) ms")

        let (hij, wild) = dnsChecks(cfg.controlDomain)
        f.dnsHijack = hij; f.dnsWildcard = wild
        log.append("dns hijack: \(opt(hij)) · wildcard: \(opt(wild))")

        f.captivePortal = await captivePortal()
        log.append("captive portal: \(opt(f.captivePortal))")

        f.tlsMitm = await tlsMitm(cfg.pinnedHost)
        log.append("tls mitm (\(cfg.pinnedHost)): \(opt(f.tlsMitm))")

        return (f, log)
    }

    private static func fmt(_ v: Double?) -> String { v.map { String(format: "%.1f", $0) } ?? "?" }
    private static func opt<T>(_ v: T?) -> String { v.map { "\($0)" } ?? "?" }
}
