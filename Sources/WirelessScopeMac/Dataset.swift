import Foundation

// Append-only writer, identical format and location to the egui app's
// dataset.rs and the Android DatasetWriter: ~/wireless-scope-data/samples.jsonl
// (+ samples.csv). Writing here merges straight into the shared dataset.

struct Dataset {
    let dir: URL
    var jsonl: URL { dir.appendingPathComponent("samples.jsonl") }
    var csv: URL { dir.appendingPathComponent("samples.csv") }

    init() {
        let home = FileManager.default.homeDirectoryForCurrentUser
        dir = home.appendingPathComponent("wireless-scope-data")
    }

    static let csvHeader =
        "timestamp,collector,label,venue,ssid,bssid,oui,locally_admin," +
        "rssi_dbm,frequency_mhz,band_ghz,security,siblings_same_ssid,times_seen," +
        "gateway_ip,gateway_mac,dhcp_dns,public_ip,public_asn_org,wan_hops," +
        "rtt_gateway_ms,rtt_wan_ms,rtt_wan_jitter_ms,dns_hijack,dns_wildcard,captive_portal,tls_mitm," +
        "verdict,score,evidence_codes"

    func count() -> Int {
        guard let s = try? String(contentsOf: jsonl, encoding: .utf8) else { return 0 }
        return s.split(separator: "\n").filter { !$0.trimmingCharacters(in: .whitespaces).isEmpty }.count
    }

    func load() -> [Sample] {
        guard let s = try? String(contentsOf: jsonl, encoding: .utf8) else { return [] }
        return s.split(separator: "\n").compactMap { line -> Sample? in
            let d = Data(String(line).utf8)
            return try? WireJSON.decoder.decode(Sample.self, from: d)
        }
    }

    @discardableResult
    func append(_ s: Sample, _ a: Assessment) throws -> Int {
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let jsonData = try WireJSON.encoder.encode(s)
        let jsonLine = String(decoding: jsonData, as: UTF8.self) + "\n"
        appendText(jsonLine, to: jsonl)

        if !FileManager.default.fileExists(atPath: csv.path) {
            appendText(Dataset.csvHeader + "\n", to: csv)
        }
        appendText(csvRow(s, a) + "\n", to: csv)
        return count()
    }

    private func appendText(_ text: String, to url: URL) {
        let data = Data(text.utf8)
        if let h = try? FileHandle(forWritingTo: url) {
            defer { try? h.close() }
            h.seekToEndOfFile()
            h.write(data)
        } else {
            try? data.write(to: url)
        }
    }

    private func q(_ s: String) -> String {
        (s.contains(",") || s.contains("\"")) ? "\"\(s.replacingOccurrences(of: "\"", with: "\"\""))\"" : s
    }
    private func b(_ v: Bool?) -> String { v == nil ? "" : (v! ? "1" : "0") }
    private func d(_ v: Double?) -> String { v.map { "\($0)" } ?? "" }

    private func csvRow(_ s: Sample, _ a: Assessment) -> String {
        let sc = s.scan, p = s.probe
        let codes = a.evidence.map { $0.code }.joined(separator: "|")
        let laBit: String = sc.locallyAdministered().map { $0 ? "1" : "0" } ?? ""
        let fields: [String] = [
            "\(s.timestamp)", q(s.collector), s.label.rawValue, s.venue.rawValue,
            q(sc.ssid), q(sc.bssid), q(sc.oui() ?? ""), laBit,
            "\(sc.rssiDbm)", "\(sc.frequencyMhz)", String(format: "%.1f", sc.bandGhz()),
            sc.security.rawValue, "\(sc.siblingsSameSsid)", "\(sc.timesSeen)",
            q(p.gatewayIp ?? ""), q(p.gatewayMac ?? ""), q(p.dhcpDns.joined(separator: "|")),
            q(p.publicIp ?? ""), q(p.publicAsnOrg ?? ""), p.wanHops.map(String.init) ?? "",
            d(p.rttGatewayMs), d(p.rttWanMs), d(p.rttWanJitterMs),
            b(p.dnsHijack), b(p.dnsWildcard), b(p.captivePortal), b(p.tlsMitm),
            a.verdict.rawValue, String(format: "%.3f", a.score), q(codes),
        ]
        return fields.joined(separator: ",")
    }
}
