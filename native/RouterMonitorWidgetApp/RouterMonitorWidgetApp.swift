import AppKit
import SwiftUI
import WidgetKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    private let dashboardURL = URL(string: "http://127.0.0.1:8200/")!
    private var opened = false

    func applicationWillFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        hideWindows()
        DispatchQueue.main.async { [weak self] in self?.hideWindows() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { [weak self] in self?.hideWindows() }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) { [weak self] in
            guard let self = self else { return }
            self.openInBrowser(self.dashboardURL)
        }
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        if let url = urls.first,
           let scheme = url.scheme?.lowercased(),
           scheme == "http" || scheme == "https" {
            openInBrowser(url)
        } else {
            openInBrowser(dashboardURL)
        }
    }

    private func hideWindows() {
        for window in NSApp.windows {
            window.alphaValue = 0
            window.orderOut(nil)
        }
    }

    private func openInBrowser(_ url: URL) {
        guard !opened else { return }
        opened = true
        NSWorkspace.shared.open(url)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.7) {
            NSApp.terminate(nil)
        }
    }
}

@main
struct RouterMonitorWidgetApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup("RouterMonitor") {
            ContentView()
        }
    }
}

struct ContentView: View {
    var body: some View {
        Text("RouterMonitor")
            .frame(width: 200, height: 80)
    }
}
