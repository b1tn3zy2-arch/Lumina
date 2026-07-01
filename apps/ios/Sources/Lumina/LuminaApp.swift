import SwiftUI

@main
struct LuminaApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
    }
}

struct ContentView: View {
    var body: some View {
        VStack {
            Text("Lumina iOS Client")
                .font(.title)
            Text("End-to-end encrypted messaging")
                .font(.subheadline)
        }
        .padding()
    }
}
