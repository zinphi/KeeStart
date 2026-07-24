// Minimal entry point — this project exists solely to provide a target
// for `xcodebuild -allowProvisioningUpdates` to create and renew code
// signing certificates and provisioning profiles.  Uses Foundation
// instead of SwiftUI to keep the build fast (no UI frameworks).
import Foundation

@main
struct KeeStartSignApp {
    static func main() {
        print("KeeStart code signing helper")
    }
}
