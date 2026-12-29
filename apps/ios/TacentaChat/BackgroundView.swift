import AVFoundation
import PhotosUI
import SwiftUI

/// What is behind the messages of one chat, on this phone only. A tap sets it.
struct BackgroundView: View {
    @EnvironmentObject var model: AppModel
    let user: String
    @State private var picked: PhotosPickerItem?
    @State private var taking = false
    @State private var problem = ""

    private var now: String? { model.chats[user]?.background }

    var body: some View {
        List {
            Section {
                // The phone's own picker: the app gets the one picture, and
                // no permission for others.
                PhotosPicker("Choose from photos", selection: $picked, matching: .images)
                if UIImagePickerController.isSourceTypeAvailable(.camera) {
                    Button("Take a photo") { Task { await askForCamera() } }
                }
            } footer: {
                Text(problem).foregroundStyle(.red)
            }
            .foregroundStyle(.primary)
            Section("Wallpapers") {
                LazyVGrid(columns: Array(repeating: GridItem(spacing: 8), count: 3), spacing: 8) {
                    if let now, !Wallpaper.all.contains(where: { $0.key == now }) { tile(now, "Your photo") }
                    tile(nil, "None")
                    ForEach(Wallpaper.all, id: \.key) { tile($0.key, $0.name) }
                }
                .listRowInsets(EdgeInsets())
                .listRowBackground(Color.clear)
            }
            Section {} footer: { Text("Only you see this background.").frame(maxWidth: .infinity) }
        }
        .navigationTitle("Background")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.hidden, for: .tabBar)
        .onChange(of: picked) { item in
            guard let item else { return }
            picked = nil
            let choice = model.choose(user)
            Task {
                let picture = try? await item.loadTransferable(type: Data.self)
                if model.isLast(choice, for: user) { use(picture) }
            }
        }
        .fullScreenCover(isPresented: $taking) {
            Camera { photo in
                taking = false
                guard let photo else { return }
                // It counts over a photo still on its way, kept or not.
                _ = model.choose(user)
                use(photo.jpegData(compressionQuality: 0.95))
            }
            .ignoresSafeArea()
        }
    }

    private func tile(_ key: String?, _ name: String) -> some View {
        Button {
            // Also the one there already: it counts over a photo still on its way.
            keep(model.setBackground(user, key))
        } label: {
            Color(.secondarySystemGroupedBackground)
                .overlay { if key == nil { Text(name).foregroundStyle(.secondary) } else { ChatBackground(name: key) } }
                .overlay(alignment: .bottom) {
                    if now == key {
                        Image(systemName: "checkmark").font(.footnote.bold()).foregroundStyle(.white)
                            .frame(maxWidth: .infinity, minHeight: 26)
                            .background(Color(red: 0, green: 0.5, blue: 0.57))
                    }
                }
                .aspectRatio(1, contentMode: .fit)
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
        .buttonStyle(.plain)
        .accessibilityLabel(name)
        .accessibilityAddTraits(now == key ? .isSelected : [])
    }

    private func keep(_ kept: Bool) {
        problem = kept ? "" : "Your phone is full, so nothing changed. Make some room first."
    }

    private func askForCamera() async {
        problem = ""
        if await AVCaptureDevice.requestAccess(for: .video) { taking = true } else {
            problem = "Tacenta needs the camera to take a picture. You can allow it in Settings."
        }
    }

    private func use(_ picture: Data?) {
        guard let picture, let jpeg = smaller(picture) else {
            problem = "That picture can't be used. Try another one."
            return
        }
        // A photo can arrive after the phone was locked.
        guard UIApplication.shared.isProtectedDataAvailable else {
            problem = "That didn't work. Try again."
            return
        }
        keep(model.setPhoto(user, jpeg))
    }
}

/// The phone's camera, inside the app: the picture does not go to Photos.
private struct Camera: UIViewControllerRepresentable {
    let done: (UIImage?) -> Void

    func makeUIViewController(context: Context) -> UIImagePickerController {
        let camera = UIImagePickerController()
        camera.sourceType = .camera
        camera.delegate = context.coordinator
        return camera
    }

    func updateUIViewController(_ camera: UIImagePickerController, context: Context) {}

    func makeCoordinator() -> Coordinator { Coordinator(done: done) }

    final class Coordinator: NSObject, UIImagePickerControllerDelegate, UINavigationControllerDelegate {
        let done: (UIImage?) -> Void
        init(done: @escaping (UIImage?) -> Void) { self.done = done }

        func imagePickerController(
            _ picker: UIImagePickerController,
            didFinishPickingMediaWithInfo info: [UIImagePickerController.InfoKey: Any]
        ) { done(info[.originalImage] as? UIImage) }

        func imagePickerControllerDidCancel(_ picker: UIImagePickerController) { done(nil) }
    }
}
