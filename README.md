# Wireless Scope (native macOS / SwiftUI)

A native Swift rebuild of the detection front end. Same job as the egui `wireless-scope`,
but it reads Wi-Fi through **CoreWLAN** instead of parsing `system_profiler` text — so RSSI,
noise, channel, band, width and security show real values with no permission, fixing the
`0`/redacted fields the egui app had.

Detection-only. It writes to the **same** `~/wireless-scope-data/` (`samples.jsonl` +
`samples.csv`), with the identical schema, so its samples merge with the egui and Android
collectors. The `collector` field is `mac-swift`.

## Build & run

```sh
swift build
./.build/debug/WirelessScopeMac
```

Or open the folder in **Xcode** and Run — a bundled run can request Location Services, which
unlocks SSID/BSSID auto-fill (see below).

## Tabs

- **Collect** — a live CoreWLAN card (SSID/BSSID/RSSI/noise/channel/band/security/tx-rate),
  Label/Venue/Security pickers, SSID/BSSID fields, **Run probe** → verdict + evidence → **Save**.
  Runs the same hybrid rules as `ws-core` (`Rules.swift`).
- **Analyze** — SSID↔BSSID↔OUI anomaly graph, a hops×RTT feature scatter coloured by label,
  and a list of saved samples with their verdicts. **Reload data** re-reads the dataset.
- **RAIM** — the position-consistency proof: editable anchors + σ/α/n, live SSE vs threshold τ,
  drawn to scale.

## Ports of `ws-core`

`Schema.swift`, `Rules.swift`, `RaimCore.swift` mirror the Rust crate (and the Kotlin app) —
same JSON keys, enum wire values, rule codes/weights/thresholds, and RAIM math. Keep all three
in lockstep.

## Location note

SSID and BSSID need Location Services, which macOS only grants a bundled, signed app — so a
plain `swift build` binary shows `bssid hidden` and you type SSID/BSSID by hand (RSSI/channel/
etc. still show). Running from Xcode (bundled) lets it prompt for Location and auto-fill them.
