import Foundation

// Client-side feature schema — mirrors ws-core/schema.rs and the Kotlin
// model/Schema.kt. JSON keys are snake_case (via keyEncodingStrategy); enum
// raw values match serde's rename_all = "snake_case", so a sample written here
// merges with the egui and Android collectors' output.

enum SampleLabel: String, Codable, CaseIterable, Identifiable {
    case legit, rogue, unknown
    var id: String { rawValue }
}

enum Venue: String, Codable, CaseIterable, Identifiable {
    case cafe, airport, hotel, campus, home, other
    var id: String { rawValue }
}

enum Security: String, Codable, CaseIterable, Identifiable {
    case open
    case wep
    case wpa2Psk = "wpa2_psk"
    case wpa2Enterprise = "wpa2_enterprise"
    case wpa3
    case other
    var id: String { rawValue }

    var strength: Int {
        switch self {
        case .open: return 0
        case .wep: return 1
        case .wpa2Psk: return 2
        case .wpa2Enterprise: return 3
        case .wpa3: return 4
        case .other: return 2
        }
    }
}

struct ScanFeatures: Codable, Equatable {
    var ssid: String
    var bssid: String
    var rssiDbm: Int
    var frequencyMhz: Int
    var security: Security
    var beaconInterval: Int?
    var siblingsSameSsid: Int
    var timesSeen: Int

    init(ssid: String, bssid: String, rssiDbm: Int = 0, frequencyMhz: Int = 0,
         security: Security = .open, beaconInterval: Int? = nil,
         siblingsSameSsid: Int = 1, timesSeen: Int = 1) {
        self.ssid = ssid; self.bssid = bssid; self.rssiDbm = rssiDbm
        self.frequencyMhz = frequencyMhz; self.security = security
        self.beaconInterval = beaconInterval; self.siblingsSameSsid = siblingsSameSsid
        self.timesSeen = timesSeen
    }

    /// Vendor OUI "aa:bb:cc", or nil if malformed.
    func oui() -> String? {
        let p = bssid.split(separator: ":")
        guard p.count == 6 else { return nil }
        return "\(p[0]):\(p[1]):\(p[2])".lowercased()
    }

    /// Locally-administered bit (software-AP / randomized MAC marker).
    func locallyAdministered() -> Bool? {
        guard let first = bssid.split(separator: ":").first,
              let b = UInt8(first, radix: 16) else { return nil }
        return (b & 0x02) != 0
    }

    func bandGhz() -> Double {
        switch frequencyMhz {
        case 2400...2500: return 2.4
        case 4900...5900: return 5.0
        case 5925...7125: return 6.0
        default: return 0.0
        }
    }
}

struct ProbeFeatures: Codable, Equatable {
    var gatewayIp: String?
    var gatewayMac: String?
    var dhcpDns: [String]
    var publicIp: String?
    var publicAsnOrg: String?
    var wanHops: Int?
    var rttGatewayMs: Double?
    var rttWanMs: Double?
    var rttWanJitterMs: Double?
    var dnsHijack: Bool?
    var dnsWildcard: Bool?
    var captivePortal: Bool?
    var tlsMitm: Bool?

    init() {
        gatewayIp = nil; gatewayMac = nil; dhcpDns = []; publicIp = nil
        publicAsnOrg = nil; wanHops = nil; rttGatewayMs = nil; rttWanMs = nil
        rttWanJitterMs = nil; dnsHijack = nil; dnsWildcard = nil
        captivePortal = nil; tlsMitm = nil
    }
}

struct Sample: Codable, Equatable, Identifiable {
    var timestamp: Int64
    var collector: String
    var label: SampleLabel
    var venue: Venue
    var scan: ScanFeatures
    var probe: ProbeFeatures
    var lat: Double?
    var lon: Double?

    var id: String { "\(timestamp)-\(scan.bssid)-\(scan.ssid)" }
}

enum WireJSON {
    static let encoder: JSONEncoder = {
        let e = JSONEncoder()
        e.keyEncodingStrategy = .convertToSnakeCase
        e.outputFormatting = [.withoutEscapingSlashes]
        return e
    }()
    static let decoder: JSONDecoder = {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return d
    }()
}
