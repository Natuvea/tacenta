import SwiftUI
import Tacenta

/// One chat: ours on the right, theirs on the left, notices in grey in the
/// middle, and a text field at the bottom.
struct ChatView: View {
    @EnvironmentObject var model: AppModel
    let user: String
    /// The message a search found, to open the chat at.
    var found: String?
    /// The chat was opened at its place already: coming back leaves it there.
    @State private var opened = false
    @State private var details = false
    /// The message picked in Details, to go to once back here.
    @State private var picked: String?
    @State private var draft = ""
    @FocusState private var typing: Bool
    /// A message nobody knows the fate of, while the person decides.
    @State private var asking: ChatLine?

    /// Below the last message.
    private static let end = "end"

    private var lines: [ChatLine] { model.chats[user]?.lines ?? [] }
    private var background: String? { model.chats[user]?.background }
    private var otherUnread: Int { model.unread(but: user) }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { scroll in
                ScrollView {
                    LazyVStack(spacing: 12) {
                        ForEach(Array(lines.enumerated()), id: \.element.id) { index, line in
                            if index == 0 || line.at.timeIntervalSince(lines[index - 1].at) > 300 {
                                Text(dayAndTime(line.at)).font(.caption2).foregroundStyle(.secondary)
                                    .readable(on: background)
                            }
                            Bubble(line: line, name: line.kind == .mine ? model.username : displayName(user), background: background) {
                                sendAgain(line)
                            }
                            .id(line.id)
                        }
                    }
                    .padding(.horizontal, 8).padding(.vertical)
                    Color.clear.frame(height: 1).id(Self.end)
                }
                .keepsPlaceUnderKeyboard()
                .onChange(of: typing) { on in
                    // Later versions keep the end in sight by themselves.
                    if #available(iOS 18, *) { return }
                    guard on else { return }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.4) {
                        withAnimation { scroll.scrollTo(Self.end, anchor: .bottom) }
                    }
                }
                .onAppear {
                    if opened { return }
                    opened = true
                    goTo(scroll)
                    // Again as the rows near there get their real heights.
                    for wait in [0, 0.1, 0.3] {
                        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { goTo(scroll) }
                    }
                }
                .onChange(of: details) { open in
                    guard !open, let line = picked else { return }
                    picked = nil
                    for wait in [0, 0.1, 0.5] {
                        DispatchQueue.main.asyncAfter(deadline: .now() + wait) { scroll.scrollTo(line, anchor: .center) }
                    }
                }
                .onChange(of: lines.count) { _ in
                    withAnimation { scroll.scrollTo(Self.end, anchor: .bottom) }
                }
            }
            HStack {
                TextField("Message", text: $draft, axis: .vertical)
                    .focused($typing)
                    .padding(.horizontal, 12).padding(.vertical, 9)
                    .background(RoundedRectangle(cornerRadius: 8).fill(Color(.systemBackground)))
                // There once there is something to send.
                if !isBlank(draft) {
                    Button("Send") {
                        model.send(draft.trimmingCharacters(in: .whitespacesAndNewlines), to: user)
                        draft = ""
                    }
                    .buttonStyle(.borderedProminent)
                }
            }
            .padding(.horizontal, 12).padding(.vertical, 8)
            .background(.bar)
        }
        // Not behind the name at the top, which must stay readable; nor does
        // the keyboard move it.
        .background { ChatBackground(name: background).ignoresSafeArea(edges: .bottom) }
        .navigationTitle(displayName(user))
        .navigationBarTitleDisplayMode(.inline)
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
                Button { details = true } label: {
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

    /// To the message a search found, or to the end.
    private func goTo(_ scroll: ScrollViewProxy) {
        if let found { scroll.scrollTo(found, anchor: .center) }
        else { scroll.scrollTo(Self.end, anchor: .bottom) }
    }

    /// At once if it was never sent; if nobody knows, the person decides.
    private func sendAgain(_ line: ChatLine) {
        if line.sending == .unknown { asking = line } else { model.sendAgain(line, to: user) }
    }
}

private extension View {
    /// On a wallpaper, small words get a plain patch behind them.
    @ViewBuilder func readable(on background: String?) -> some View {
        if background == nil { self } else {
            padding(.horizontal, 8).padding(.vertical, 3)
                .background(RoundedRectangle(cornerRadius: 8).fill(Color(.systemBackground).opacity(0.8)))
        }
    }

    /// The end of what is shown stays in sight when the keyboard comes up.
    @ViewBuilder func keepsPlaceUnderKeyboard() -> some View {
        if #available(iOS 18, *) { defaultScrollAnchor(.bottom, for: .sizeChanges) } else { self }
    }
}

struct Bubble: View {
    let line: ChatLine
    /// Who wrote it, for the picture.
    let name: String
    /// The chat's, if it has one.
    var background: String?
    let sendAgain: () -> Void

    private var mine: Bool { line.kind == .mine }

    var body: some View {
        if line.kind == .notice {
            Text(line.text).font(.footnote).foregroundStyle(.secondary)
                .multilineTextAlignment(.center).readable(on: background).padding(.horizontal, 24)
        } else {
            HStack(alignment: .top, spacing: 4) {
                if mine { Spacer(minLength: 44) } else { picture }
                VStack(alignment: mine ? .trailing : .leading, spacing: 2) {
                    Text(line.text)
                        .padding(.vertical, 9).padding(mine ? .leading : .trailing, 12)
                        .padding(mine ? .trailing : .leading, 18)
                        .frame(minHeight: 40)
                        .background(BubbleShape(mine: mine)
                            .fill(mine ? Color.teal.opacity(0.35) : Color(.secondarySystemBackground)))
                        // Ours lets some of what is behind through.
                        .background(BubbleShape(mine: mine).fill(Color(.systemBackground)))
                        .accessibilityLabel(mine && line.delivered ? "\(line.text), delivered" : line.text)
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
