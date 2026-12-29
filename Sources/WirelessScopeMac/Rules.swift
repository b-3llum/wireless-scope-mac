import Foundation

// Hybrid expert system — faithful port of ws-core/rules.rs (same codes,
// weights, thresholds). Keep in lockstep with the Rust and Kotlin versions.

enum Verdict: String { case legit, suspicious, rogue }
enum Severity { case critical, high, medium, low }

struct Evidence: Identifiable {
    let code: String
    let severity: Severity
    let why: String
    let weight: Double
    let provable: Bool
    var id: String { code }
}

struct Assessment {
    let verdict: Verdict
    let score: Double
    let evidence: [Evidence]
}

struct SsidContext {
    var strongestSecuritySeen: Security?
    var knownOuis: [String]
    init(strongestSecuritySeen: Security? = nil, knownOuis: [String] = []) {
        self.strongestSecuritySeen = strongestSecuritySeen
        self.knownOuis = knownOuis
    }
}

private let ROGUE_AT = 0.60
private let SUSPICIOUS_AT = 0.30

func assess(_ s: Sample, _ ctx: SsidContext = SsidContext()) -> Assessment {
    var ev: [Evidence] = []

    // ---- Tier 1: hard rules (sound) ------------------------------------
    if s.probe.tlsMitm == true {
        ev.append(Evidence(code: "TLS_MITM", severity: .critical,
            why: "A pinned HTTPS host presented a certificate that did not chain to a public root or did not match its known fingerprint. Only an on-path attacker terminating TLS can cause this; a legitimate AP forwards encrypted bytes it cannot read.",
            weight: 0, provable: true))
    }
    if s.probe.dnsHijack == true {
        ev.append(Evidence(code: "DNS_HIJACK", severity: .critical,
            why: "The network's resolver returned an address for a control domain that disagrees with an authenticated DoH answer and is not a known CDN. The network is rewriting DNS.",
            weight: 0, provable: true))
    }
    if s.probe.dnsWildcard == true {
        ev.append(Evidence(code: "DNS_WILDCARD", severity: .critical,
            why: "A guaranteed-nonexistent domain resolved to a routable address. A correct resolver returns NXDOMAIN; this one fabricates answers (forced portal or interception).",
            weight: 0, provable: true))
    }
    if ev.contains(where: { $0.severity == .critical }) {
        return Assessment(verdict: .rogue, score: 1.0, evidence: ev)
    }

    // ---- Tier 2: soft signals ------------------------------------------
    var score = 0.0
    func add(_ code: String, _ sev: Severity, _ why: String, _ w: Double) {
        score += w
        ev.append(Evidence(code: code, severity: sev, why: why, weight: w, provable: false))
    }

    if s.scan.locallyAdministered() == true {
        add("SOFT_AP_MAC", .medium,
            "The BSSID has the locally-administered bit set, typical of a software access point (hostapd or a phone hotspot) rather than a hardware NIC.", 0.25)
    }

    if let org = s.probe.publicAsnOrg?.lowercased() {
        let mobile = ["mobile", "cellular", "wireless", "lte", "t-mobile", "verizon",
                      "orange", "vodafone", "at&t", "free mobile", "bouygues"]
        if mobile.contains(where: { org.contains($0) }) {
            add("CARRIER_UPLINK", .high,
                "Public egress is on a mobile-carrier network (\(s.probe.publicAsnOrg!)), which a fixed venue hotspot would not use — consistent with a rogue relaying through a phone.", 0.4)
        }
    }

    if let h = s.probe.wanHops, h >= 2 {
        add("EXTRA_HOPS", .medium,
            "\(h) hops to the WAN anchor before leaving the local network, more than a direct uplink; a relay adds hops.", 0.2)
    }

    if let j = s.probe.rttWanJitterMs, j >= 40.0 {
        add("HIGH_JITTER", .low,
            "WAN round-trip jitter is high (\(String(format: "%.0f", j)) ms), as seen on bridged or cellular-backed links.", 0.15)
    }

    if let prev = ctx.strongestSecuritySeen, s.scan.security.strength < prev.strength {
        add("SEC_DOWNGRADE", .high,
            "This SSID has been seen with stronger security before; it is now \(s.scan.security.rawValue), weaker than the \(prev.rawValue) seen earlier — a classic evil-twin lure.", 0.4)
    }

    if let oui = s.scan.oui(), !ctx.knownOuis.isEmpty, !ctx.knownOuis.contains(oui) {
        add("NEW_OUI", .medium,
            "A new vendor OUI (\(oui)) is advertising this SSID, not seen for it before.", 0.25)
    }

    if s.probe.captivePortal == true {
        add("CAPTIVE_PORTAL", .low, "A captive portal intercepted the connectivity check.", 0.1)
    }

    let clamped = min(max(score, 0.0), 1.0)
    let verdict: Verdict = clamped >= ROGUE_AT ? .rogue : (clamped >= SUSPICIOUS_AT ? .suspicious : .legit)
    return Assessment(verdict: verdict, score: clamped, evidence: ev)
}
