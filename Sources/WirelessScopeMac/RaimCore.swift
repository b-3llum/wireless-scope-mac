import Foundation

// Position-consistency test with a provable false-alarm bound — port of
// ws-core/raim.rs. SSE/σ² ~ χ²(m−2) under "no rogue"; threshold
// τ = σ²·χ²₁₋α(m−2) gives false-alarm probability = α by construction.

struct RaimAnchor: Identifiable {
    let id = UUID()
    var x: Double
    var y: Double
    var rssiDbm: Double
    var p0Dbm: Double
    var d0M: Double
    var n: Double

    /// Invert the log-distance model: d = d0 · 10^((P0 − RSSI)/(10n)).
    func rangeM() -> Double {
        d0M * pow(10.0, (p0Dbm - rssiDbm) / (10.0 * n))
    }
}

struct RaimResult {
    var x: Double
    var y: Double
    var sse: Double
    var threshold: Double
    var roguePresent: Bool
    var dof: Int
}

enum Raim {
    private static func solve2(_ a: Double, _ b: Double, _ c: Double, _ d: Double, _ e: Double) -> (Double, Double)? {
        let det = a * c - b * b
        if abs(det) < 1e-9 { return nil }
        return ((d * c - b * e) / det, (a * e - b * d) / det)
    }

    private static func trilaterate(_ anchors: [RaimAnchor]) -> (Double, Double)? {
        guard anchors.count >= 3 else { return nil }
        let x1 = anchors[0].x, y1 = anchors[0].y, d1 = anchors[0].rangeM()
        var saa = 0.0, sab = 0.0, sbb = 0.0, sad = 0.0, sbd = 0.0
        for an in anchors.dropFirst() {
            let ai = 2.0 * (an.x - x1)
            let bi = 2.0 * (an.y - y1)
            let di = an.rangeM()
            let ri = (an.x * an.x - x1 * x1) + (an.y * an.y - y1 * y1) - (di * di - d1 * d1)
            saa += ai * ai; sab += ai * bi; sbb += bi * bi
            sad += ai * ri; sbd += bi * ri
        }
        return solve2(saa, sab, sbb, sad, sbd)
    }

    private static func sseAt(_ anchors: [RaimAnchor], _ x: Double, _ y: Double) -> Double {
        anchors.reduce(0.0) { acc, an in
            let dx = an.x - x, dy = an.y - y
            let fitted = (dx * dx + dy * dy).squareRoot()
            let r = an.rangeM() - fitted
            return acc + r * r
        }
    }

    /// χ²_{1−α}(k) via Wilson–Hilferty.
    static func chi2Quantile(_ k: Int, _ z: Double) -> Double {
        let kf = Double(k)
        let t = 1.0 - 2.0 / (9.0 * kf) + z * (2.0 / (9.0 * kf)).squareRoot()
        return kf * t * t * t
    }

    static func zForAlpha(_ alpha: Double) -> Double {
        if alpha <= 0.001 { return 3.090 }
        if alpha <= 0.01 { return 2.326 }
        if alpha <= 0.05 { return 1.645 }
        if alpha <= 0.10 { return 1.282 }
        return 0.674
    }

    static func check(_ anchors: [RaimAnchor], sigmaM: Double, alpha: Double) -> RaimResult? {
        guard anchors.count >= 4 else { return nil }
        guard let (x, y) = trilaterate(anchors) else { return nil }
        let sse = sseAt(anchors, x, y)
        let dof = anchors.count - 2
        let threshold = sigmaM * sigmaM * chi2Quantile(dof, zForAlpha(alpha))
        return RaimResult(x: x, y: y, sse: sse, threshold: threshold,
                          roguePresent: sse > threshold, dof: dof)
    }
}
