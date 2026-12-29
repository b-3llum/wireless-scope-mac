import SwiftUI
import AppKit

@main
struct WirelessScopeApp: App {
    @StateObject private var model = AppModel()

    init() {
        // A non-bundled SPM executable launches as an accessory by default
        // (no Dock icon, window stays in the background). Make it a regular
        // foreground app so the window reliably appears up front.
        NSApplication.shared.setActivationPolicy(.regular)
    }

    var body: some Scene {
        WindowGroup("Wireless Scope") {
            ContentView().environmentObject(model)
                .frame(minWidth: 720, minHeight: 560)
                .onAppear { NSApplication.shared.activate(ignoringOtherApps: true) }
        }
        .windowStyle(.titleBar)
    }
}

@MainActor
final class AppModel: ObservableObject {
    let dataset = Dataset()

    // Live Wi-Fi + probe.
    @Published var live = WiFiReader.read()
    @Published var probe: ProbeFeatures?
    @Published var log: [String] = []
    @Published var busy = false

    // Collect form.
    @Published var label: SampleLabel = .unknown
    @Published var venue: Venue = .cafe
    @Published var ssid = ""
    @Published var bssid = ""
    @Published var security: Security = .open
    @Published var saveMsg = ""

    // Data / analysis.
    @Published var saved: [Sample] = []

    // RAIM.
    @Published var anchors: [RaimAnchor] = [
        RaimAnchor(x: 0, y: 0, rssiDbm: -70, p0Dbm: -40, d0M: 1, n: 3),
        RaimAnchor(x: 10, y: 0, rssiDbm: -70, p0Dbm: -40, d0M: 1, n: 3),
        RaimAnchor(x: 0, y: 10, rssiDbm: -70, p0Dbm: -40, d0M: 1, n: 3),
        RaimAnchor(x: 10, y: 10, rssiDbm: -70, p0Dbm: -40, d0M: 1, n: 3),
    ]
    @Published var raimSigma = 1.5
    @Published var raimAlpha = 0.05
    @Published var plP0 = -40.0
    @Published var plN = 3.0

    private var wifiTimer: Timer?

    init() {
        saved = dataset.load()
        refreshWiFi(fill: true)
        // The driver readout is live: re-poll so a card read while Wi-Fi was
        // still associating (e.g. right after boot) corrects itself instead of
        // staying pinned at 0.
        wifiTimer = Timer.scheduledTimer(withTimeInterval: 2.0, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refreshWiFi(fill: true) }
        }
    }

    func refreshWiFi(fill: Bool) {
        live = WiFiReader.read()
        if fill {
            if ssid.isEmpty, let s = live.ssid { ssid = s }
            if bssid.isEmpty, let b = live.bssid { bssid = b }
            if live.available { security = live.security }
        }
    }

    func currentSample() -> Sample? {
        guard let probe else { return nil }
        let scan = ScanFeatures(
            ssid: ssid,
            bssid: bssid.trimmingCharacters(in: .whitespaces).lowercased(),
            rssiDbm: live.available ? live.rssiDbm : 0,
            frequencyMhz: live.available ? live.frequencyMhz : 0,
            security: security
        )
        return Sample(
            timestamp: Int64(Date().timeIntervalSince1970),
            collector: "mac-swift",
            label: label, venue: venue, scan: scan, probe: probe, lat: nil, lon: nil
        )
    }

    func runProbe() {
        guard !busy else { return }
        busy = true; saveMsg = ""
        refreshWiFi(fill: true)
        Task {
            let (p, lg) = await Probes.collect()
            self.probe = p
            self.log = lg
            self.busy = false
        }
    }

    func save() {
        guard let s = currentSample() else { return }
        let a = assess(s)
        do {
            let n = try dataset.append(s, a)
            saved = dataset.load()
            saveMsg = "saved · \(n) total → \(dataset.jsonl.path)"
        } catch {
            saveMsg = "save failed: \(error.localizedDescription)"
        }
    }

    func reload() { saved = dataset.load() }
}

struct ContentView: View {
    var body: some View {
        TabView {
            CollectView().tabItem { Text("Collect") }
            AnalyzeView().tabItem { Text("Analyze") }
            RaimView().tabItem { Text("RAIM") }
        }
        .padding(10)
    }
}
