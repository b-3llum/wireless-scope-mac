import Foundation
import CoreWLAN

// Live Wi-Fi readout via CoreWLAN. Unlike the egui app (which parsed
// system_profiler text and got 0/redacted), RSSI, channel, band, width and
// security come straight from the driver with no permission needed. SSID and
// BSSID need Location Services granted to the running app; when unavailable
// they come back nil and the user fills them (or auto-fills in a signed build).

struct LiveWiFi {
    var ssid: String?
    var bssid: String?
    var rssiDbm: Int
    var frequencyMhz: Int
    var channel: Int
    var bandGhz: Double
    var security: Security
    var noiseDbm: Int
    var txRateMbps: Double
    var available: Bool
}

enum WiFiReader {
    static func read() -> LiveWiFi {
        guard let iface = CWWiFiClient.shared().interface() else {
            return LiveWiFi(ssid: nil, bssid: nil, rssiDbm: 0, frequencyMhz: 0, channel: 0,
                            bandGhz: 0, security: .open, noiseDbm: 0, txRateMbps: 0, available: false)
        }
        let ch = iface.wlanChannel()
        let channel = ch?.channelNumber ?? 0
        let band = ch?.channelBand ?? .bandUnknown
        let bandGhz: Double
        let freq: Int
        switch band {
        case .band2GHz:
            bandGhz = 2.4
            freq = channel == 14 ? 2484 : 2407 + channel * 5
        case .band5GHz:
            bandGhz = 5.0
            freq = 5000 + channel * 5
        case .band6GHz:
            bandGhz = 6.0
            freq = 5950 + channel * 5
        default:
            bandGhz = 0
            freq = 0
        }
        return LiveWiFi(
            ssid: iface.ssid(),
            bssid: iface.bssid()?.lowercased(),
            rssiDbm: iface.rssiValue(),
            frequencyMhz: freq,
            channel: channel,
            bandGhz: bandGhz,
            security: mapSecurity(iface.security()),
            noiseDbm: iface.noiseMeasurement(),
            txRateMbps: iface.transmitRate(),
            available: iface.ssid() != nil || iface.rssiValue() != 0
        )
    }

    private static func mapSecurity(_ s: CWSecurity) -> Security {
        switch s {
        case .none: return .open
        case .WEP, .dynamicWEP: return .wep
        case .wpaPersonal, .wpaPersonalMixed, .wpa2Personal, .personal: return .wpa2Psk
        case .wpa3Personal, .wpa3Transition, .wpa3Enterprise: return .wpa3
        case .wpaEnterprise, .wpaEnterpriseMixed, .wpa2Enterprise, .enterprise: return .wpa2Enterprise
        default: return .other
        }
    }
}
