import AppKit
import SwiftUI
import WidgetKit

@main
struct SnapshotTool {
    static func main() {
        let data = RouterData(
            cpu: nil,
            load1: nil,
            memPct: nil,
            memUsedKB: nil,
            memTotalKB: nil,
            uptime: 387304.92,
            onlineCurrent: 17,
            onlinePeak: 17,
            downRate: 4_408_686,
            upRate: 271_757,
            topSiteName: "谷歌",
            topSiteTotal: 50_224_596,
            todayDown: 12_799_462_251,
            todayUp: 1_413_911_331,
            errorCount: 60,
            ok: true,
            updated: Date()
        )
        let entry = RouterEntry(date: Date(), data: data)
        let view = ZStack {
            LinearGradient(
                colors: [
                    Color(red: 17.0 / 255.0, green: 24.0 / 255.0, blue: 46.0 / 255.0),
                    Color(red: 11.0 / 255.0, green: 17.0 / 255.0, blue: 34.0 / 255.0)
                ],
                startPoint: .top,
                endPoint: .bottom
            )
            RouterWidgetView(entry: entry)
        }
        .frame(width: 360, height: 170)
        .clipShape(RoundedRectangle(cornerRadius: 20, style: .continuous))

        let renderer = ImageRenderer(content: view)
        renderer.scale = 2.0
        guard
            let image = renderer.nsImage,
            let tiff = image.tiffRepresentation,
            let rep = NSBitmapImageRep(data: tiff),
            let png = rep.representation(using: .png, properties: [:])
        else {
            fputs("render failed\n", stderr)
            exit(1)
        }
        let out = CommandLine.arguments.count > 1
            ? CommandLine.arguments[1]
            : "/tmp/routermonitor-widget.png"
        do {
            try png.write(to: URL(fileURLWithPath: out))
            print("wrote \(out)")
        } catch {
            fputs("write failed: \(error)\n", stderr)
            exit(1)
        }
    }
}
