import Foundation
import SwiftUI
import WidgetKit

struct RouterData {
    var cpu: Double?
    var load1: Double?
    var memPct: Double?
    var memUsedKB: Double?
    var memTotalKB: Double?
    var uptime: Double?
    var onlineCurrent: Int?
    var onlinePeak: Int?
    var downRate: Double
    var upRate: Double
    var topSiteName: String?
    var topSiteTotal: Double?
    var todayDown: Double?
    var todayUp: Double?
    var errorCount: Int
    var ok: Bool
    var updated: Date?
}

extension RouterData {
    static let placeholder = RouterData(
        cpu: 12.3,
        load1: 0.56,
        memPct: 45.6,
        memUsedKB: 80000,
        memTotalKB: 183076,
        uptime: 374352,
        onlineCurrent: 8,
        onlinePeak: 12,
        downRate: 2_400_000,
        upRate: 350_000,
        topSiteName: "微信",
        topSiteTotal: 177_000_000,
        todayDown: 11_281_586_360,
        todayUp: 1_020_129_594,
        errorCount: 3,
        ok: true,
        updated: Date()
    )

    static let empty = RouterData(
        cpu: nil,
        load1: nil,
        memPct: nil,
        memUsedKB: nil,
        memTotalKB: nil,
        uptime: nil,
        onlineCurrent: nil,
        onlinePeak: nil,
        downRate: 0,
        upRate: 0,
        topSiteName: nil,
        topSiteTotal: nil,
        todayDown: nil,
        todayUp: nil,
        errorCount: 0,
        ok: false,
        updated: nil
    )
}

enum DashboardLoader {
    static func load(completion: @escaping (RouterData) -> Void) {
        guard let url = URL(string: "http://127.0.0.1:8200/api/dashboard") else {
            completion(.empty)
            return
        }
        var request = URLRequest(url: url)
        request.timeoutInterval = 4
        request.cachePolicy = .reloadIgnoringLocalCacheData
        URLSession.shared.dataTask(with: request) { data, _, _ in
            guard let data = data,
                  let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                completion(.empty)
                return
            }
            completion(parse(obj))
        }.resume()
    }

    private static func number(_ value: Any?) -> Double? {
        if let n = value as? NSNumber { return n.doubleValue }
        if let d = value as? Double { return d }
        return nil
    }

    private static func integer(_ value: Any?) -> Int? {
        if let n = value as? NSNumber { return n.intValue }
        if let i = value as? Int { return i }
        return nil
    }

    private static func parse(_ obj: [String: Any]) -> RouterData {
        let router = obj["router"] as? [String: Any] ?? [:]
        let online = obj["online"] as? [String: Any] ?? [:]
        let status = obj["status"] as? [String: Any] ?? [:]
        let trafficDay = obj["traffic_day"] as? [String: Any] ?? [:]
        let devices = obj["devices"] as? [[String: Any]] ?? []
        let errors = obj["errors"] as? [Any] ?? []

        let downRate = devices.reduce(0.0) { $0 + (number($1["down_rate"]) ?? 0) }
        let upRate = devices.reduce(0.0) { $0 + (number($1["up_rate"]) ?? 0) }

        var topSiteName: String?
        var topSiteTotal: Double?
        if let sites = obj["site_traffic"] as? [String: Any] {
            var best: (String, Double)?
            for (name, raw) in sites where name != "__other__" {
                guard let dict = raw as? [String: Any] else { continue }
                let total = number(dict["total"]) ?? 0
                if best == nil || total > best!.1 {
                    best = (name, total)
                }
            }
            topSiteName = best?.0
            topSiteTotal = best?.1
        }

        let agent = (status["agent"] as? Bool) ?? false
        let capture = (status["capture"] as? Bool) ?? false

        return RouterData(
            cpu: number(router["cpu"]),
            load1: number(router["load1"]),
            memPct: number(router["mem_pct"]),
            memUsedKB: number(router["mem_used_kb"]),
            memTotalKB: number(router["mem_total_kb"]),
            uptime: number(router["uptime"]),
            onlineCurrent: integer(online["current"]),
            onlinePeak: integer(online["peak"]),
            downRate: downRate,
            upRate: upRate,
            topSiteName: topSiteName,
            topSiteTotal: topSiteTotal,
            todayDown: number(trafficDay["total_down"]),
            todayUp: number(trafficDay["total_up"]),
            errorCount: errors.count,
            ok: agent && capture,
            updated: number(obj["now"]).map { Date(timeIntervalSince1970: $0) }
        )
    }
}

private let rmTextColor = Color(red: 0.91, green: 0.93, blue: 1.0)
private let rmMutedColor = Color(red: 0.55, green: 0.61, blue: 0.77)
private let rmBlueColor = Color(red: 0.376, green: 0.647, blue: 0.98)
private let rmGreenColor = Color(red: 0.204, green: 0.827, blue: 0.6)
private let rmAmberColor = Color(red: 0.984, green: 0.749, blue: 0.141)
private let rmRedColor = Color(red: 0.973, green: 0.443, blue: 0.443)

private func rmFormatBytes(_ value: Double) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var v = max(0, value)
    var i = 0
    while v >= 1024 && i < units.count - 1 {
        v /= 1024
        i += 1
    }
    if i == 0 {
        return String(format: "%.0f %@", v, units[i])
    }
    return String(format: v >= 100 ? "%.0f %@" : "%.1f %@", v, units[i])
}

private func rmFormatRate(_ value: Double) -> String {
    rmFormatBytes(value) + "/s"
}

private func rmFormatUptime(_ seconds: Double) -> String {
    let total = Int(max(0, seconds))
    let d = total / 86400
    let h = (total % 86400) / 3600
    let m = (total % 3600) / 60
    if d > 0 { return "\(d)天\(h)时" }
    if h > 0 { return "\(h)时\(m)分" }
    return "\(m)分"
}

struct RouterEntry: TimelineEntry {
    let date: Date
    let data: RouterData
}

struct RouterProvider: TimelineProvider {
    func placeholder(in context: Context) -> RouterEntry {
        RouterEntry(date: Date(), data: .placeholder)
    }

    func getSnapshot(in context: Context, completion: @escaping (RouterEntry) -> Void) {
        if context.isPreview {
            completion(RouterEntry(date: Date(), data: .placeholder))
            return
        }
        DashboardLoader.load { data in
            completion(RouterEntry(date: Date(), data: data))
        }
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<RouterEntry>) -> Void) {
        DashboardLoader.load { data in
            let now = Date()
            let entry = RouterEntry(date: now, data: data)
            let refresh = now.addingTimeInterval(60)
            completion(Timeline(entries: [entry], policy: .after(refresh)))
        }
    }
}

struct MetricTile: View {
    let label: String
    let value: String
    let sub: String
    let progress: Double
    let color: Color
    var valueSize: CGFloat = 18

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.system(size: 8.5, weight: .medium))
                .foregroundStyle(rmMutedColor)
                .lineLimit(1)
            Text(value)
                .font(.system(size: valueSize, weight: .bold, design: .monospaced))
                .foregroundStyle(rmTextColor)
                .lineLimit(1)
                .minimumScaleFactor(0.55)
            Text(sub)
                .font(.system(size: 8.5, design: .monospaced))
                .foregroundStyle(rmMutedColor)
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Spacer(minLength: 0)
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.white.opacity(0.09))
                    Capsule()
                        .fill(color)
                        .frame(width: max(0, min(1, progress)) * geo.size.width)
                }
            }
            .frame(height: 3)
        }
        .padding(9)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .background(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .fill(rmBlueColor.opacity(0.07))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .stroke(rmBlueColor.opacity(0.14), lineWidth: 1)
        )
    }
}

struct RouterWidgetView: View {
    var entry: RouterEntry

    private static let timeFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm"
        return formatter
    }()

    private func topSiteText(_ data: RouterData) -> String {
        guard let name = data.topSiteName, let total = data.topSiteTotal else {
            return "暂无站点数据"
        }
        return "最多流量 \(name) " + rmFormatBytes(total)
    }

    var body: some View {
        let data = entry.data
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Text("RouterMonitor")
                    .font(.system(size: 12.5, weight: .bold))
                    .foregroundStyle(rmTextColor)
                Spacer(minLength: 4)
                HStack(spacing: 3) {
                    Circle()
                        .fill(data.ok ? rmGreenColor : rmRedColor)
                        .frame(width: 5, height: 5)
                    Text(data.ok ? "正常" : "异常")
                        .font(.system(size: 8.5, weight: .semibold))
                        .foregroundStyle(data.ok ? rmGreenColor : rmRedColor)
                }
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule().fill((data.ok ? rmGreenColor : rmRedColor).opacity(0.14)))
                Text("更新 " + Self.timeFormatter.string(from: data.updated ?? entry.date))
                    .font(.system(size: 8.5, design: .monospaced))
                    .foregroundStyle(rmMutedColor)
            }

            HStack(spacing: 8) {
                MetricTile(
                    label: "在线设备",
                    value: (data.onlineCurrent.map { "\($0)" } ?? "--") + " / " + (data.onlinePeak.map { "\($0)" } ?? "--"),
                    sub: "运行 " + rmFormatUptime(data.uptime ?? 0),
                    progress: (data.onlinePeak ?? 0) > 0
                        ? Double(data.onlineCurrent ?? 0) / Double(data.onlinePeak ?? 1)
                        : 0,
                    color: rmGreenColor,
                    valueSize: 16
                )
                MetricTile(
                    label: "实时速率",
                    value: "↓ " + rmFormatRate(data.downRate),
                    sub: "↑ " + rmFormatRate(data.upRate),
                    progress: 1,
                    color: rmBlueColor,
                    valueSize: 13
                )
                MetricTile(
                    label: "今日流量",
                    value: "↓ " + rmFormatBytes(data.todayDown ?? 0),
                    sub: "↑ " + rmFormatBytes(data.todayUp ?? 0),
                    progress: 1,
                    color: rmGreenColor,
                    valueSize: 13
                )
            }

            HStack(spacing: 8) {
                Text(topSiteText(data))
                Spacer(minLength: 4)
                HStack(spacing: 3) {
                    Circle()
                        .fill(data.errorCount > 0 ? rmAmberColor : rmMutedColor)
                        .frame(width: 4, height: 4)
                    Text("错误 \(data.errorCount)")
                }
            }
            .font(.system(size: 8.5, design: .monospaced))
            .foregroundStyle(rmMutedColor)
            .lineLimit(1)
        }
        .padding(16)
    }
}

struct RouterMonitorWidget: Widget {
    let kind = "RouterMonitorWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: RouterProvider()) { entry in
            Link(destination: URL(string: "http://127.0.0.1:8200/")!) {
                RouterWidgetView(entry: entry)
            }
            .containerBackground(for: .widget) {
                LinearGradient(
                    colors: [
                        Color(red: 17.0 / 255.0, green: 24.0 / 255.0, blue: 46.0 / 255.0),
                        Color(red: 11.0 / 255.0, green: 17.0 / 255.0, blue: 34.0 / 255.0)
                    ],
                    startPoint: .top,
                    endPoint: .bottom
                )
            }
            .widgetURL(URL(string: "http://127.0.0.1:8200/"))
        }
        .configurationDisplayName("RouterMonitor")
        .description("网络在线设备与流量")
        .supportedFamilies([.systemMedium])
        .contentMarginsDisabled()
    }
}

#if !SNAPSHOT
@main
struct RouterMonitorWidgetBundle: WidgetBundle {
    var body: some Widget {
        RouterMonitorWidget()
    }
}
#endif
