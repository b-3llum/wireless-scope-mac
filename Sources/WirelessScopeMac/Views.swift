import SwiftUI

// MARK: - Collect

struct CollectView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        let sample = model.currentSample()
        let assessment = sample.map { assess($0) }

        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                Text("Join the network to test, label it, then Run probe. Probes are ordinary client traffic — nothing is transmitted.")
                    .font(.caption).foregroundStyle(.secondary)

                liveCard

                HStack(spacing: 12) {
                    Picker("Label", selection: $model.label) {
                        ForEach(SampleLabel.allCases) { Text($0.rawValue).tag($0) }
                    }.frame(width: 190)
                    Picker("Venue", selection: $model.venue) {
                        ForEach(Venue.allCases) { Text($0.rawValue).tag($0) }
                    }.frame(width: 190)
                }
                HStack(spacing: 12) {
                    TextField("SSID", text: $model.ssid).textFieldStyle(.roundedBorder)
                    Picker("Security", selection: $model.security) {
                        ForEach(Security.allCases) { Text($0.rawValue).tag($0) }
                    }.frame(width: 210)
                }
                TextField("BSSID (aa:bb:cc:dd:ee:ff)", text: $model.bssid).textFieldStyle(.roundedBorder)

                HStack {
                    Button(action: { model.runProbe() }) { Text("▶ Run probe") }
                        .disabled(model.busy)
                    if model.busy { ProgressView().controlSize(.small); Text("probing…").font(.caption) }
                }

                Divider()

                if let a = assessment {
                    verdictView(a)
                    Divider()
                    let canSave = !model.ssid.trimmingCharacters(in: .whitespaces).isEmpty && model.label != .unknown
                    HStack {
                        Button(action: { model.save() }) { Text("💾 Save sample") }.disabled(!canSave)
                        if !canSave { Text("set an SSID and a non-Unknown label to save").font(.caption).foregroundStyle(.secondary) }
                    }
                    if !model.saveMsg.isEmpty {
                        Text(model.saveMsg).font(.caption).foregroundStyle(.green)
                    }
                } else {
                    Text("run a probe to see the assessment").foregroundStyle(.secondary)
                }

                if !model.log.isEmpty {
                    Divider()
                    Text("probe detail").font(.caption).foregroundStyle(.secondary)
                    ForEach(Array(model.log.enumerated()), id: \.offset) { _, l in
                        Text(l).font(.system(.caption, design: .monospaced))
                    }
                }
            }
            .padding(4)
        }
    }

    private var liveCard: some View {
        GroupBox {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text(model.live.available ? "Live Wi-Fi (CoreWLAN)" : "Wi-Fi not associated")
                        .font(.caption).foregroundStyle(.secondary)
                    if model.live.available {
                        Text("\(model.live.ssid ?? "·") · \(model.live.bssid ?? "bssid hidden (grant Location)")")
                            .font(.system(.body, design: .monospaced))
                        Text("\(model.live.rssiDbm) dBm · noise \(model.live.noiseDbm) dBm · ch \(model.live.channel) · \(String(format: "%.0f", model.live.bandGhz)) GHz · \(model.live.security.rawValue) · \(String(format: "%.0f", model.live.txRateMbps)) Mbps")
                            .font(.caption)
                    }
                }
                Spacer()
                Button("⟳ Wi-Fi") { model.refreshWiFi(fill: true) }
            }
        }
    }

    private func verdictView(_ a: Assessment) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 10) {
                Text(a.verdict.rawValue.uppercased())
                    .font(.title3).bold().foregroundStyle(verdictColor(a.verdict))
                Text("\(Int(a.score * 100))% rogue-likelihood").font(.subheadline)
                if a.evidence.contains(where: { $0.provable }) {
                    Text("· proven on-path attacker").font(.caption).foregroundStyle(.red)
                }
            }
            if a.evidence.isEmpty {
                Text("no anomalies in the probed features").font(.caption).foregroundStyle(.secondary)
            }
            ForEach(a.evidence) { e in
                VStack(alignment: .leading, spacing: 1) {
                    Text("● \(e.code) \(e.provable ? "[sound]" : String(format: "[+%.2f]", e.weight))")
                        .font(.caption).bold().foregroundStyle(sevColor(e.severity))
                    Text(e.why).font(.caption2)
                }
            }
        }
    }
}

func verdictColor(_ v: Verdict) -> Color {
    switch v { case .legit: return .green; case .suspicious: return .yellow; case .rogue: return .red }
}
func sevColor(_ s: Severity) -> Color {
    switch s { case .critical: return .red; case .high: return .orange; case .medium: return .yellow; case .low: return .gray }
}

// MARK: - Analyze

struct AnalyzeView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button("⟳ Reload data") { model.reload() }
                Text("\(model.saved.count) samples").foregroundStyle(.secondary)
            }
            Text("Anomaly graph — red SSID: more than one vendor OUI · red BSSID: rogue · orange: software-AP MAC")
                .font(.caption).foregroundStyle(.secondary)
            AnomalyGraph(samples: model.saved).frame(height: 240)
                .background(Color(nsColor: .textBackgroundColor)).cornerRadius(6)

            Text("Feature space — X hops · Y WAN RTT · green legit, red rogue, grey unknown")
                .font(.caption).foregroundStyle(.secondary)
            FeatureScatter(samples: model.saved).frame(height: 180)
                .background(Color(nsColor: .textBackgroundColor)).cornerRadius(6)

            Text("Samples").font(.caption).foregroundStyle(.secondary)
            List(model.saved) { s in
                let a = assess(s)
                HStack {
                    Text(a.verdict.rawValue.uppercased()).bold().foregroundStyle(verdictColor(a.verdict)).frame(width: 90, alignment: .leading)
                    Text(s.scan.ssid).frame(width: 160, alignment: .leading)
                    Text(s.scan.bssid).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    Spacer()
                    Text(s.label.rawValue).font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .padding(4)
    }
}

struct AnomalyGraph: View {
    let samples: [Sample]
    var body: some View {
        Canvas { ctx, size in
            let g = buildGraph(samples)
            if g.bssids.isEmpty {
                ctx.draw(Text("no saved samples with SSID+BSSID").font(.caption).foregroundStyle(.secondary),
                         at: CGPoint(x: size.width / 2, y: size.height / 2))
                return
            }
            let colX: [CGFloat] = [90, size.width / 2, size.width - 90]
            func place(_ i: Int, _ count: Int, _ x: CGFloat) -> CGPoint {
                let y = 24 + (CGFloat(i) + 0.5) * (size.height - 30) / CGFloat(max(count, 1))
                return CGPoint(x: x, y: y)
            }
            let sp = (0..<g.ssids.count).map { place($0, g.ssids.count, colX[0]) }
            let bp = (0..<g.bssids.count).map { place($0, g.bssids.count, colX[1]) }
            let op = (0..<g.ouis.count).map { place($0, g.ouis.count, colX[2]) }

            for (s, b) in g.ssidBssid {
                var path = Path(); path.move(to: sp[s]); path.addLine(to: bp[b])
                ctx.stroke(path, with: .color(g.ssidAnom[s] ? .red : .gray.opacity(0.4)),
                           lineWidth: g.ssidAnom[s] ? 1.8 : 1)
            }
            for (b, o) in g.bssidOui {
                var path = Path(); path.move(to: bp[b]); path.addLine(to: op[o])
                ctx.stroke(path, with: .color(.gray.opacity(0.4)), lineWidth: 1)
            }
            for (i, p) in sp.enumerated() {
                ctx.fill(dot(p), with: .color(g.ssidAnom[i] ? .red : .blue))
                ctx.draw(Text(g.ssids[i]).font(.caption2), at: CGPoint(x: p.x - 8, y: p.y), anchor: .trailing)
            }
            for (i, p) in bp.enumerated() {
                let c: Color = g.bssidRogue[i] ? .red : (g.bssidSoftAp[i] ? .orange : .green)
                ctx.fill(dot(p), with: .color(c))
                ctx.draw(Text(String(g.bssids[i].prefix(8))).font(.caption2), at: CGPoint(x: p.x, y: p.y - 9), anchor: .center)
            }
            for (i, p) in op.enumerated() {
                ctx.fill(dot(p), with: .color(.purple))
                ctx.draw(Text(g.ouis[i]).font(.caption2), at: CGPoint(x: p.x + 8, y: p.y), anchor: .leading)
            }
        }
    }
    private func dot(_ p: CGPoint) -> Path { Path(ellipseIn: CGRect(x: p.x - 4, y: p.y - 4, width: 8, height: 8)) }
}

struct FeatureScatter: View {
    let samples: [Sample]
    var body: some View {
        Canvas { ctx, size in
            if samples.isEmpty {
                ctx.draw(Text("no samples").font(.caption).foregroundStyle(.secondary),
                         at: CGPoint(x: size.width / 2, y: size.height / 2)); return
            }
            let hops = samples.map { Double($0.probe.wanHops ?? 0) }
            let rtts = samples.map { $0.probe.rttWanMs ?? 0 }
            let hx = max(hops.max() ?? 1, 1), ry = max(rtts.max() ?? 1, 1)
            for s in samples {
                let x = 20 + (Double(s.probe.wanHops ?? 0) / hx) * (size.width - 40)
                let y = size.height - 20 - ((s.probe.rttWanMs ?? 0) / ry) * (size.height - 40)
                let c: Color = s.label == .rogue ? .red : (s.label == .legit ? .green : .gray)
                ctx.fill(Path(ellipseIn: CGRect(x: x - 3.5, y: y - 3.5, width: 7, height: 7)), with: .color(c))
            }
        }
    }
}

struct GraphData {
    var ssids: [String] = [], bssids: [String] = [], ouis: [String] = []
    var ssidBssid: [(Int, Int)] = [], bssidOui: [(Int, Int)] = []
    var ssidAnom: [Bool] = [], bssidRogue: [Bool] = [], bssidSoftAp: [Bool] = []
}

func buildGraph(_ samples: [Sample]) -> GraphData {
    var g = GraphData()
    func idx(_ arr: inout [String], _ s: String) -> Int {
        if let i = arr.firstIndex(of: s) { return i }; arr.append(s); return arr.count - 1
    }
    var ssidOuiSet: [Int: Set<Int>] = [:]
    for s in samples where !s.scan.ssid.isEmpty && !s.scan.bssid.isEmpty {
        let si = idx(&g.ssids, s.scan.ssid)
        let bi = idx(&g.bssids, s.scan.bssid)
        let oi = idx(&g.ouis, s.scan.oui() ?? "??")
        if !g.ssidBssid.contains(where: { $0 == (si, bi) }) { g.ssidBssid.append((si, bi)) }
        if !g.bssidOui.contains(where: { $0 == (bi, oi) }) { g.bssidOui.append((bi, oi)) }
        ssidOuiSet[si, default: []].insert(oi)
        while g.bssidRogue.count <= bi { g.bssidRogue.append(false); g.bssidSoftAp.append(false) }
        if s.label == .rogue { g.bssidRogue[bi] = true }
        if s.scan.locallyAdministered() == true { g.bssidSoftAp[bi] = true }
    }
    g.ssidAnom = (0..<g.ssids.count).map { (ssidOuiSet[$0]?.count ?? 0) > 1 }
    return g
}

// MARK: - RAIM

struct RaimView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        // Apply shared path-loss params to a local copy (never mutate @Published
        // state during body evaluation), then check.
        let synced = model.anchors.map { a -> RaimAnchor in
            var a = a; a.p0Dbm = model.plP0; a.n = model.plN; return a
        }
        let res = Raim.check(synced, sigmaM: model.raimSigma, alpha: model.raimAlpha)

        return VStack(alignment: .leading, spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                Text("RAIM — Autonomous integrity check")
                    .font(.headline)
                Text("Borrowed from GPS: given several APs at known spots, your position is solved from their signal strengths, then each AP's reading is checked against that fit. A rogue AP imitating a legit one from a different physical location won't fit the geometry the others agree on, so its residual spikes and the check flags ROGUE PRESENT. Applies only when you have multiple anchors with rough geometry (a phone moving through a space, or several known APs); for a lone phone vs. one suspect AP, use Collect → Run probe instead.")
                    .font(.caption).foregroundStyle(.secondary)
                Text("SSE/σ² ~ χ²(m−2) under ‘no rogue’; residual crosses τ = σ²·χ²₁₋α(m−2). False-alarm rate = α by construction.")
                    .font(.caption2).foregroundStyle(.tertiary)
            }

            HStack {
                Text("σ"); Stepper(value: $model.raimSigma, in: 0.1...20, step: 0.1) { Text(String(format: "%.1f m", model.raimSigma)) }.frame(width: 150)
                Picker("α", selection: $model.raimAlpha) {
                    ForEach([0.001, 0.01, 0.05, 0.10], id: \.self) { Text(String(format: "%.3f", $0)).tag($0) }
                }.frame(width: 120)
                Text("n"); Stepper(value: $model.plN, in: 1.5...5, step: 0.1) { Text(String(format: "%.1f", model.plN)) }.frame(width: 120)
                Button("+ anchor") {
                    model.anchors.append(RaimAnchor(x: 5, y: 5, rssiDbm: -70, p0Dbm: model.plP0, d0M: 1, n: model.plN))
                }
            }

            HStack(alignment: .top, spacing: 16) {
                VStack(alignment: .leading) {
                    ForEach(Array(model.anchors.enumerated()), id: \.element.id) { i, _ in
                        HStack(spacing: 6) {
                            Text("\(i + 1)").frame(width: 16)
                            field("x", $model.anchors[i].x)
                            field("y", $model.anchors[i].y)
                            field("dBm", $model.anchors[i].rssiDbm)
                            if model.anchors.count > 4 {
                                Button("✕") { model.anchors.remove(at: i) }.buttonStyle(.borderless)
                            }
                        }
                    }
                }
                .frame(width: 320)

                VStack(alignment: .leading, spacing: 4) {
                    if let r = res {
                        Text(r.roguePresent ? "ROGUE PRESENT" : "CONSISTENT")
                            .font(.headline).foregroundStyle(r.roguePresent ? .red : .green)
                        Text(String(format: "position  ≈ (%.2f, %.2f) m", r.x, r.y)).font(.system(.caption, design: .monospaced))
                        Text(String(format: "SSE       = %.3f m²", r.sse)).font(.system(.caption, design: .monospaced))
                        Text(String(format: "threshold = %.3f m² (τ)", r.threshold)).font(.system(.caption, design: .monospaced))
                        Text("dof       = \(r.dof)").font(.system(.caption, design: .monospaced))
                    } else {
                        Text("need ≥ 4 anchors").foregroundStyle(.secondary)
                    }
                }
            }

            RaimCanvas(anchors: synced, res: res)
                .frame(maxWidth: .infinity, minHeight: 220)
                .background(Color(nsColor: .textBackgroundColor)).cornerRadius(6)
        }
        .padding(4)
    }

    private func field(_ label: String, _ v: Binding<Double>) -> some View {
        HStack(spacing: 2) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            TextField(label, value: v, format: .number).textFieldStyle(.roundedBorder).frame(width: 64)
        }
    }
}

struct RaimCanvas: View {
    let anchors: [RaimAnchor]
    let res: RaimResult?
    var body: some View {
        Canvas { ctx, size in
            guard anchors.count >= 4 else {
                ctx.draw(Text("add ≥ 4 anchors").font(.caption).foregroundStyle(.secondary),
                         at: CGPoint(x: size.width / 2, y: size.height / 2)); return
            }
            var minx = Double.infinity, miny = Double.infinity, maxx = -Double.infinity, maxy = -Double.infinity
            for a in anchors {
                let r = a.rangeM()
                minx = min(minx, a.x - r); maxx = max(maxx, a.x + r)
                miny = min(miny, a.y - r); maxy = max(maxy, a.y + r)
            }
            let pad = 0.08 * max(maxx - minx, maxy - miny, 1)
            minx -= pad; miny -= pad; maxx += pad; maxy += pad
            let s = min((size.width - 20) / max(maxx - minx, 1e-6), (size.height - 20) / max(maxy - miny, 1e-6))
            func toScreen(_ x: Double, _ y: Double) -> CGPoint {
                CGPoint(x: 10 + (x - minx) * s, y: size.height - 10 - (y - miny) * s)
            }
            for a in anchors {
                let c = toScreen(a.x, a.y)
                let rr = a.rangeM() * s
                ctx.stroke(Path(ellipseIn: CGRect(x: c.x - rr, y: c.y - rr, width: rr * 2, height: rr * 2)),
                           with: .color(.gray.opacity(0.35)), lineWidth: 1)
                ctx.fill(Path(ellipseIn: CGRect(x: c.x - 4, y: c.y - 4, width: 8, height: 8)), with: .color(.blue))
            }
            if let r = res {
                let c = toScreen(r.x, r.y)
                let col: Color = r.roguePresent ? .red : .green
                for k in 0..<4 {
                    let a0 = Double(k) * .pi / 4
                    var path = Path()
                    path.move(to: CGPoint(x: c.x + cos(a0) * 8, y: c.y + sin(a0) * 8))
                    path.addLine(to: CGPoint(x: c.x - cos(a0) * 8, y: c.y - sin(a0) * 8))
                    ctx.stroke(path, with: .color(col), lineWidth: 2)
                }
            }
        }
    }
}
