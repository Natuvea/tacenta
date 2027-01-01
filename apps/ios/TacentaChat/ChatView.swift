import SwiftUI
import Tacenta

/// One chat: ours on the right, theirs on the left, notices in grey in the
/// middle, and a text field at the bottom.
struct ChatView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.accessibilityVoiceOverEnabled) private var voiceOver
    let user: String
    /// The message a search found, to open the chat at.
    var found: String?
    @State private var details = false
    /// The message picked in Details, to go to once back here.
    @State private var picked: String?
    @State private var draft = ""
    /// Counts what takes the person to the latest messages: they sent one, or asked.
    @State private var toLatest = 0
    @State private var below = Below()
    /// A message nobody knows the fate of, while the person decides.
    @State private var asking: ChatLine?
    /// A message too long for a bubble, open on a page of its own.
    @State private var reading: ChatLine?

    private var lines: [ChatLine] { model.chats[user]?.lines ?? [] }
    private var background: String? { model.chats[user]?.background }
    private var otherUnread: Int { model.unread(but: user) }

    var body: some View {
        VStack(spacing: 0) {
            MessageList(lines: lines, background: background, found: found, picked: picked,
                        toLatest: toLatest, below: $below) { line, timed in
                VStack(spacing: 12) {
                    if timed {
                        Text(dayAndTime(line.at)).font(.caption2).foregroundStyle(.secondary)
                            .readable(on: background)
                    }
                    Bubble(line: line, name: line.kind == .mine ? model.username : displayName(user),
                           background: background, readAll: { reading = line }) {
                        sendAgain(line)
                    }
                }
            }
            // Messages go under the bar at the top, not under the keyboard.
            .ignoresSafeArea(.container, edges: .top)
            // Always there for VoiceOver: when the button it is on goes away,
            // it moves to the first message, and takes the chat along.
            .overlay(alignment: .bottomTrailing) { if below.new > 0 || below.far || voiceOver { latest } }
            if model.isBlocked(user) {
                Text(Policy.shared.say(Policy.shared.block.chat, displayName(user)))
                    .foregroundStyle(.secondary).frame(maxWidth: .infinity).padding(16).background(.bar)
            } else {
                writing
            }
        }
        // Not behind the name at the top, which must stay readable; nor does
        // the keyboard move it.
        .background { ChatBackground(name: background).ignoresSafeArea(edges: .bottom) }
        .navigationTitle(displayName(user))
        .navigationBarTitleDisplayMode(.inline)
        .barOverMessages()
        .toolbar(.hidden, for: .tabBar)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                if otherUnread > 0 {
                    Text(otherUnread > 99 ? "99+" : "\(otherUnread)").font(.subheadline.bold())
                        .padding(.horizontal, 8)
                        .accessibilityLabel("\(otherUnread) unread in other chats")
                }
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button { picked = nil; details = true } label: {
                    Image(systemName: "ellipsis").accessibilityLabel("Details")
                }
            }
        }
        .navigationDestination(isPresented: $details) {
            DetailsView(user: user) { line in
                picked = line
                details = false
            }
        }
        .sheet(item: $reading) { line in
            NavigationStack {
                LongText(text: line.text)
                    .navigationTitle(line.kind == .mine ? "Your message" : displayName(user))
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar { Button("Done") { reading = nil } }
            }
        }
        .alert(
            "Send it again? \(displayName(user)) might get it twice.",
            isPresented: Binding(get: { asking != nil }, set: { if !$0 { asking = nil } }),
            presenting: asking
        ) { line in
            Button("Send again") { model.sendAgain(line, to: user) }
            Button("Cancel", role: .cancel) {}
        }
        .onAppear { model.openUser = user; model.openChat(user); model.askToNotify() }
        .onDisappear { if model.openUser == user { model.openUser = nil } }
    }

    /// Back to the end, for somebody far from it or with new messages there:
    /// how many, or an arrow.
    private var latest: some View {
        Button { toLatest += 1 } label: {
            Group {
                if below.new > 0 { Text(below.new > 99 ? "99+" : "\(below.new)").bold() }
                else { Image(systemName: "arrow.down").fontWeight(.semibold) }
            }
            // The largest words would not fit.
            .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
            .frame(width: 48, height: 48)
            .background(Circle().fill(Color(.secondarySystemGroupedBackground)).shadow(radius: 3, y: 1))
            .contentShape(Circle())
        }
        .accessibilityLabel((below.new > 0 ? "\(below.new) new. " : "") + "Go to the latest messages")
        .padding(16)
    }

    /// Where the person writes.
    private var writing: some View {
        HStack {
            TextField("Message", text: $draft, axis: .vertical)
                .padding(.horizontal, 12).padding(.vertical, 9)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color(.systemBackground)))
            // There once there is something to send.
            if !isBlank(draft) {
                Button("Send") {
                    model.send(draft.trimmingCharacters(in: .whitespacesAndNewlines), to: user)
                    draft = ""
                    toLatest += 1
                }
                .buttonStyle(.borderedProminent)
            }
        }
        .padding(.horizontal, 12).padding(.vertical, 8)
        .background(.bar)
    }

    /// At once if it was never sent; if nobody knows, the person decides.
    private func sendAgain(_ line: ChatLine) {
        if line.sending == .unknown { asking = line } else { model.sendAgain(line, to: user) }
    }
}

private extension View {
    /// Before iOS 26 the bar may not notice what a table puts under it.
    @ViewBuilder func barOverMessages() -> some View {
        if #available(iOS 26, *) { self } else { toolbarBackground(.visible, for: .navigationBar) }
    }

    /// On a wallpaper, small words get a plain patch behind them.
    @ViewBuilder func readable(on background: String?) -> some View {
        if background == nil { self } else {
            padding(.horizontal, 8).padding(.vertical, 3)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color(.systemBackground).opacity(0.8)))
        }
    }
}

struct Bubble: View {
    let line: ChatLine
    /// Who wrote it, for the picture.
    let name: String
    /// The chat's, if it has one.
    var background: String?
    let readAll: () -> Void
    let sendAgain: () -> Void

    private var mine: Bool { line.kind == .mine }
    /// All of it, or its beginning: one very tall bubble can leave the whole
    /// chat blank.
    private var shown: String { beginning(of: line.text) ?? line.text }

    var body: some View {
        if line.kind == .notice {
            Text(line.text).font(.footnote).foregroundStyle(.secondary)
                .multilineTextAlignment(.center).readable(on: background).padding(.horizontal, 24)
        } else {
            HStack(alignment: .top, spacing: 4) {
                if mine { Spacer(minLength: 44) } else { picture }
                VStack(alignment: mine ? .trailing : .leading, spacing: 2) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(shown)
                            .accessibilityLabel(mine && line.delivered ? "\(shown), delivered" : shown)
                        if shown != line.text { Button("Read all", action: readAll).bold() }
                    }
                        .padding(.vertical, 9).padding(mine ? .leading : .trailing, 12)
                        .padding(mine ? .trailing : .leading, 18)
                        .frame(minHeight: 40)
                        .background(BubbleShape(mine: mine)
                            .fill(mine ? Color.teal.opacity(0.35) : Color(.secondarySystemBackground)))
                        // Ours lets some of what is behind through.
                        .background(BubbleShape(mine: mine).fill(Color(.systemBackground)))
                    if let status = line.status {
                        Text(status).font(.footnote).foregroundStyle(.secondary)
                            .multilineTextAlignment(mine ? .trailing : .leading)
                            .readable(on: background)
                            .accessibilityAddTraits(line.canSendAgain ? .isButton : [])
                    }
                }
                .contentShape(Rectangle())
                .onTapGesture { if line.canSendAgain { sendAgain() } }
                if mine { picture } else { Spacer(minLength: 44) }
            }
        }
    }

    private var picture: some View { Avatar(name: name, size: 40).accessibilityHidden(true) }
}

/// The back of a message, with a small point towards the picture beside it.
struct BubbleShape: Shape {
    let mine: Bool

    func path(in rect: CGRect) -> Path {
        let point: CGFloat = 6
        let from = mine ? rect.maxX - point : rect.minX + point
        var path = Path(roundedRect: CGRect(x: mine ? rect.minX : from, y: rect.minY,
                                            width: rect.width - point, height: rect.height), cornerRadius: 6)
        path.move(to: CGPoint(x: from, y: rect.minY + 14))
        path.addLine(to: CGPoint(x: mine ? rect.maxX : rect.minX, y: rect.minY + 20))
        path.addLine(to: CGPoint(x: from, y: rect.minY + 26))
        path.closeSubpath()
        return path
    }
}

/// A text to read and copy from, however long: a text view draws only what is
/// in sight.
private struct LongText: UIViewRepresentable {
    let text: String

    func makeUIView(context: Context) -> UITextView {
        // The older layout: the newer one leaves one very tall paragraph blank.
        let view = UITextView(usingTextLayoutManager: false)
        view.isEditable = false
        view.font = .preferredFont(forTextStyle: .body)
        view.adjustsFontForContentSizeCategory = true
        view.textContainerInset = UIEdgeInsets(top: 8, left: 12, bottom: 8, right: 12)
        view.text = text
        return view
    }

    func updateUIView(_ view: UITextView, context: Context) {}
}
