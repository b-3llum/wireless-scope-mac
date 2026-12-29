import XCTest
@testable import WirelessScopeMac

// Parity tests: these mirror ws-core's Rust unit tests (schema.rs, rules.rs,
// raim.rs). If the Swift port drifts, these catch it before it shows up as a
// wrong verdict or an unmergeable row.

final class SchemaTests: XCTestCase {
    private func scan(_ bssid: String) -> ScanFeatures {
        ScanFeatures(ssid: "Cafe_Free", bssid: bssid, rssiDbm: -55, frequencyMhz: 2437,
                     security: .open, beaconInterval: 100, siblingsSameSsid: 1, timesSeen: 3)
    }

    func testOui() {
        XCTAssertEqual(scan("A4:2B:B0:11:22:33").oui(), "a4:2b:b0")
        XCTAssertNil(scan("not-a-mac").oui())
    }

    func testLocallyAdministered() {
        XCTAssertEqual(scan("02:11:22:aa:bb:cc").locallyAdministered(), true)
        XCTAssertEqual(scan("a4:2b:b0:11:22:33").locallyAdministered(), false)
    }

    func testBand() {
        XCTAssertEqual(scan("a4:2b:b0:11:22:33").bandGhz(), 2.4)
        var s = scan("a4:2b:b0:11:22:33"); s.frequencyMhz = 5180
        XCTAssertEqual(s.bandGhz(), 5.0)
        s.frequencyMhz = 5955
        XCTAssertEqual(s.bandGhz(), 6.0)
    }

    func testSecurityOrdering() {
        XCTAssertGreaterThan(Security.wpa3.strength, Security.wpa2Psk.strength)
        XCTAssertGreaterThan(Security.wpa2Psk.strength, Security.open.strength)
    }

    func testSampleRoundTripSnakeCase() throws {
        var probe = ProbeFeatures(); probe.tlsMitm = true
        let s = Sample(timestamp: 1_700_000_000, collector: "mac-swift", label: .rogue,
                       venue: .cafe, scan: scan("02:11:22:aa:bb:cc"), probe: probe, lat: nil, lon: nil)
        let data = try WireJSON.encoder.encode(s)
        let json = String(decoding: data, as: UTF8.self)
        // Wire keys must be snake_case to merge with the Rust/Kotlin collectors.
        XCTAssertTrue(json.contains("\"rssi_dbm\""), json)
        XCTAssertTrue(json.contains("\"tls_mitm\":true"), json)
        XCTAssertTrue(json.contains("\"label\":\"rogue\""), json)
        let back = try WireJSON.decoder.decode(Sample.self, from: data)
        XCTAssertEqual(back, s)
    }
}

final class RulesTests: XCTestCase {
    private func base() -> Sample {
        let scan = ScanFeatures(ssid: "Cafe_Free", bssid: "a4:2b:b0:11:22:33", rssiDbm: -55,
                                frequencyMhz: 2437, security: .wpa2Psk, beaconInterval: 100,
                                siblingsSameSsid: 1, timesSeen: 5)
        return Sample(timestamp: 0, collector: "test", label: .unknown, venue: .cafe,
                      scan: scan, probe: ProbeFeatures(), lat: nil, lon: nil)
    }

    func testCleanIsLegit() {
        let a = assess(base())
        XCTAssertEqual(a.verdict, .legit)
        XCTAssertLessThan(a.score, 0.30)
    }

    func testTlsMitmForcesRogue() {
        var s = base(); s.probe.tlsMitm = true
        let a = assess(s)
        XCTAssertEqual(a.verdict, .rogue)
        XCTAssertEqual(a.score, 1.0)
        XCTAssertTrue(a.evidence.contains { $0.code == "TLS_MITM" && $0.provable })
    }

    func testHardRuleShortCircuits() {
        var s = base(); s.probe.dnsHijack = true
        s.scan.bssid = "02:11:22:aa:bb:cc" // would also trip SOFT_AP_MAC
        let a = assess(s)
        XCTAssertTrue(a.evidence.allSatisfy { $0.severity == .critical })
    }

    func testStackedSoftReachRogue() {
        var s = base()
        s.scan.bssid = "02:11:22:aa:bb:cc"        // SOFT_AP_MAC 0.25
        s.probe.publicAsnOrg = "Free Mobile"       // CARRIER_UPLINK 0.40
        let a = assess(s)
        XCTAssertEqual(a.verdict, .rogue)
        XCTAssertFalse(a.evidence.contains { $0.provable })
    }

    func testSecurityDowngrade() {
        var s = base(); s.scan.security = .open
        let a = assess(s, SsidContext(strongestSecuritySeen: .wpa2Psk))
        XCTAssertTrue(a.evidence.contains { $0.code == "SEC_DOWNGRADE" })
        XCTAssertGreaterThanOrEqual(a.score, 0.30)
    }

    func testSingleSoftIsLegit() {
        var s = base(); s.scan.bssid = "02:11:22:aa:bb:cc" // one 0.25 signal
        XCTAssertEqual(assess(s).verdict, .legit) // 0.25 < 0.30
    }
}

final class RaimTests: XCTestCase {
    private func honest(_ x: Double, _ y: Double, _ cx: Double, _ cy: Double) -> RaimAnchor {
        let n = 3.0, p0 = -40.0, d0 = 1.0
        let dist = max(((x - cx) * (x - cx) + (y - cy) * (y - cy)).squareRoot(), d0)
        let rssi = p0 - 10 * n * (dist / d0).logarithm10()
        return RaimAnchor(x: x, y: y, rssiDbm: rssi, p0Dbm: p0, d0M: d0, n: n)
    }

    func testChi2Quantile() {
        let q = Raim.chi2Quantile(2, Raim.zForAlpha(0.05)) // ≈ 5.99
        XCTAssertEqual(q, 5.99, accuracy: 0.6)
    }

    func testHonestConsistent() {
        let a = [honest(0, 0, 5, 5), honest(10, 0, 5, 5), honest(0, 10, 5, 5),
                 honest(10, 10, 5, 5), honest(5, 12, 5, 5)]
        let r = try! XCTUnwrap(Raim.check(a, sigmaM: 2.0, alpha: 0.05))
        XCTAssertFalse(r.roguePresent)
        XCTAssertLessThan(r.sse, 1e-3)
        XCTAssertEqual(r.x, 5.0, accuracy: 0.2)
        XCTAssertEqual(r.y, 5.0, accuracy: 0.2)
    }

    func testRogueBreaksConsistency() {
        var a = [honest(0, 0, 5, 5), honest(10, 0, 5, 5), honest(0, 10, 5, 5),
                 honest(10, 10, 5, 5), honest(5, 12, 5, 5)]
        a[2].rssiDbm += 35.0
        let r = try! XCTUnwrap(Raim.check(a, sigmaM: 1.5, alpha: 0.05))
        XCTAssertTrue(r.roguePresent)
    }

    func testTooFewAnchors() {
        let a = [honest(0, 0, 5, 5), honest(10, 0, 5, 5), honest(0, 10, 5, 5)]
        XCTAssertNil(Raim.check(a, sigmaM: 2.0, alpha: 0.05))
    }
}

private extension Double {
    func logarithm10() -> Double { Foundation.log10(self) }
}
