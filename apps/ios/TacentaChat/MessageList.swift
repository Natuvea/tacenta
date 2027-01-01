import SwiftUI

/// What is under the edge of the screen.
struct Below: Equatable {
    /// Messages from the friend that were not on the screen yet.
    var new = 0
    /// More than two screens.
    var far = false
}

/// The rows of a chat, however many: only those on the screen exist. UIKit's
/// table, not SwiftUI's lazy stack, which can freeze the app or show nothing
/// where rows of very different heights meet.
struct MessageList<Row: View>: UIViewRepresentable {
    let lines: [ChatLine]
    /// The rows look different on another one.
    let background: String?
    /// The message to open at; the end without one.
    let found: String?
    /// A message to go to now.
    let picked: String?
    /// Goes to the end at each change.
    let toLatest: Int
    @Binding var below: Below
    /// One message, with the time above it or not.
    let row: (ChatLine, Bool) -> Row

    func makeUIView(context: Context) -> MessageTable {
        let table = MessageTable(at: found)
        table.toLatest = toLatest
        table.tell = { below = $0 }
        return table
    }

    func updateUIView(_ table: MessageTable, context: Context) {
        table.content = { line, timed in
            UIHostingConfiguration { row(line, timed).frame(maxWidth: .infinity) }
                .minSize(width: 0, height: 0)
                .margins(.horizontal, 8).margins(.vertical, MessageTable.gap / 2)
        }
        table.show(lines, on: background)
        table.go(to: picked)
        if table.toLatest != toLatest { table.toEnd() }
        table.toLatest = toLatest
    }
}

final class MessageTable: UITableView, UITableViewDataSource, UITableViewDelegate {
    /// Between two messages.
    static let gap: CGFloat = 12
    private enum Place: Equatable { case end, line(String) }

    var content: ((ChatLine, Bool) -> any UIContentConfiguration)?
    var tell: ((Below) -> Void)?
    var toLatest = 0
    private var told = Below()
    /// How far the person has come: messages after it are new to them.
    private var seen = 0
    private var lines: [ChatLine] = []
    private var background: String?
    private var picked: String?
    /// The heights seen so far, by message: the table forgets them, and a new
    /// guess for a row above would move what is on the screen.
    private var heights: [String: CGFloat] = [:]
    private var font = UIFont.preferredFont(forTextStyle: .body)
    private var size = CGSize.zero
    /// Where to go once the table is on the screen.
    private var goal: Place?
    /// To move there where the person sees it, if it is near.
    private var gliding = false
    /// Where the person is: at the end, or at the message in the middle.
    private var place = Place.end
    /// The message the chat went to for them, until they scroll.
    private var brought: Place?
    /// The row in the middle, how far down it was, what the table was scrolled
    /// to then, and how much of the row was above the middle.
    private var middle: (row: Int, y: CGFloat, at: CGFloat, part: CGFloat)?
    /// That part, to go back to in a row that gets another height.
    private var part: CGFloat?

    init(at found: String?) {
        goal = found.map { .line($0) } ?? .end
        super.init(frame: .zero, style: .plain)
        backgroundColor = .clear
        separatorStyle = .none
        allowsSelection = false
        contentInset = UIEdgeInsets(top: 16 - Self.gap / 2, left: 0, bottom: 25 - Self.gap / 2, right: 0)
        register(MessageCell.self, forCellReuseIdentifier: "line")
        dataSource = self
        delegate = self
    }

    required init?(coder: NSCoder) { fatalError("not from a storyboard") }

    func show(_ new: [ChatLine], on wallpaper: String?) {
        let old = lines
        if background == wallpaper, new == old { return }
        // A person at the end stays there, and any other where they are.
        let atEnd = goal.map { $0 == .end } ?? (place == .end || gliding)
        seen = old.isEmpty ? new.count : min(seen, new.count)
        if background != wallpaper {
            background = wallpaper
            lines = new
            measureAgain()
        } else if window == nil || old.isEmpty || new.count < old.count {
            lines = new
            reloadData()
        } else {
            let changed = old.indices.filter { old[$0] != new[$0] || isTimed($0, in: old) != isTimed($0, in: new) }
            for at in changed { heights[new[at].id] = heights[old[at].id] }
            // One that was sent again has another id now.
            for at in changed where place == .line(old[at].id) {
                place = .line(new[at].id)
                if brought != nil { brought = place }
            }
            // Not all of them anew: VoiceOver stays at the one it reads.
            UIView.performWithoutAnimation {
                performBatchUpdates {
                    lines = new
                    insertRows(at: (old.count..<new.count).map { IndexPath(row: $0, section: 0) }, with: .none)
                }
                reconfigureRows(at: changed.map { IndexPath(row: $0, section: 0) })
            }
        }
        if atEnd, !old.isEmpty { toEnd() }
        setNeedsLayout()
    }

    func go(to line: String?) {
        if let line, line != picked { (goal, part) = (.line(line), nil); setNeedsLayout() }
        picked = line
    }

    func toEnd() {
        goal = .end
        brought = nil
        gliding = window != nil
        // What comes while another page is on top was not seen.
        if gliding { seen = lines.count }
        setNeedsLayout()
    }

    override func layoutSubviews() {
        let old = size
        size = bounds.size
        if old.width > 0, old.width != size.width {
            measureAgain()
        } else if old.height > 0, old.height != size.height {
            // The end of what is shown stays in sight when the keyboard comes up.
            if gliding || place == .end { goal = goal ?? .end }
            else if brought != nil { goal = goal ?? place }
            else { contentOffset.y = max(top, min(contentOffset.y + old.height - size.height, bottom)) }
        }
        let high = contentSize.height
        super.layoutSubviews()
        if contentSize.height != high, goal == nil { stay() }
        if let goal, window != nil, size.height > 0 { arrive(at: goal) }
        for path in indexPathsForVisibleRows ?? [] { heights[lines[path.row].id] = rectForRow(at: path).height }
        middle = indexPathForRow(at: CGPoint(x: 0, y: bounds.midY)).map {
            let row = rectForRow(at: $0)
            return ($0.row, row.minY, contentOffset.y, (bounds.midY - row.minY) / max(1, row.height))
        }
        // VoiceOver scrolls without a drag.
        if goal == nil, let gone = brought, !(indexPathsForVisibleRows ?? []).contains(where: { .line(lines[$0.row].id) == gone }) {
            brought = nil
        }
        if contentOffset.y > bottom - 2 { place = .end }
        else if let middle { place = brought ?? .line(lines[middle.row].id) }
        sayBelow()
    }

    private func sayBelow() {
        guard window != nil, goal == nil else { return }
        if let last = indexPathsForVisibleRows?.last { seen = max(seen, last.row + 1) }
        let now = Below(new: newAfter(seen, in: lines), far: bottom - contentOffset.y > 2 * size.height)
        if now == told { return }
        told = now
        // Not while the screen is being laid out.
        DispatchQueue.main.async { [weak self] in self?.tell?(now) }
    }

    /// Rows got their real heights. While the person scrolls, the table moves
    /// along with those above; when only VoiceOver looked at them, it does not.
    private func stay() {
        guard let middle, middle.row < lines.count, middle.at == contentOffset.y else { return }
        if place == .end { goal = .end; return }
        contentOffset.y += rectForRow(at: IndexPath(row: middle.row, section: 0)).minY - middle.y
    }

    private func arrive(at place: Place) {
        goal = nil
        let far = bottom - contentOffset.y
        gliding = gliding && place == .end && far > 1 && far < 2 * size.height
        if gliding { return setContentOffset(CGPoint(x: 0, y: bottom), animated: true) }
        var row = lines.count - 1, side = ScrollPosition.bottom
        if case .line(let id) = place, let found = lines.firstIndex(where: { $0.id == id }) { (row, side) = (found, .middle) }
        brought = side == .bottom || part != nil ? nil : place
        defer { part = nil }
        // Again as the rows near there get their real heights.
        for _ in 0..<3 where row >= 0 {
            // One taller than the screen, from where it begins.
            if side != .bottom {
                let screen = bounds.inset(by: adjustedContentInset).height
                side = rectForRow(at: IndexPath(row: row, section: 0)).height > screen ? .top : .middle
            }
            scrollToRow(at: IndexPath(row: row, section: 0), at: side, animated: false)
            if let part, side != .bottom {
                let rect = rectForRow(at: IndexPath(row: row, section: 0))
                contentOffset.y = max(top, min(rect.minY + part * rect.height - bounds.height / 2, bottom))
            }
            super.layoutSubviews()
        }
    }

    func scrollViewWillBeginDragging(_ view: UIScrollView) {
        brought = nil
        gliding = false
    }

    /// A tap on the clock.
    func scrollViewShouldScrollToTop(_ view: UIScrollView) -> Bool {
        scrollViewWillBeginDragging(view)
        return true
    }

    func scrollViewDidEndScrollingAnimation(_ view: UIScrollView) {
        // Now exactly: the last rows may not be as high as guessed.
        if gliding { toEnd() }
        gliding = false
    }

    override func adjustedContentInsetDidChange() {
        super.adjustedContentInsetDidChange()
        if place == .end, goal == nil { toEnd() }
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        setNeedsLayout()
    }

    override func traitCollectionDidChange(_ before: UITraitCollection?) {
        super.traitCollectionDidChange(before)
        if UIFont.preferredFont(forTextStyle: .body).pointSize != font.pointSize { measureAgain() }
    }

    private var top: CGFloat { -adjustedContentInset.top }
    private var bottom: CGFloat { max(top, contentSize.height + adjustedContentInset.bottom - bounds.height) }

    /// Every row gets another height; the person stays where they are.
    private func measureAgain() {
        font = .preferredFont(forTextStyle: .body)
        heights = [:]
        if goal == nil, brought == nil { part = middle?.part }
        goal = goal ?? place
        reloadData()
    }

    /// The first message, and one five minutes after the one before.
    private func isTimed(_ at: Int, in lines: [ChatLine]) -> Bool {
        at == 0 || lines[at].at.timeIntervalSince(lines[at - 1].at) > 300
    }

    func tableView(_ table: UITableView, numberOfRowsInSection section: Int) -> Int { lines.count }

    func tableView(_ table: UITableView, cellForRowAt path: IndexPath) -> UITableViewCell {
        let cell = table.dequeueReusableCell(withIdentifier: "line", for: path)
        cell.backgroundConfiguration = .clear()
        cell.contentConfiguration = content?(lines[path.row], isTimed(path.row, in: lines))
        let id = lines[path.row].id
        (cell as? MessageCell)?.measured = { [weak self] in self?.heights[id] = $0 }
        return cell
    }

    /// Asked for every row at once, so a quick guess for those not seen yet.
    func tableView(_ table: UITableView, estimatedHeightForRowAt path: IndexPath) -> CGFloat {
        let line = lines[path.row]
        if let known = heights[line.id] { return known }
        let across = max(1, (bounds.width - 134) / (font.pointSize * 0.47))
        let down = (CGFloat(min(line.text.utf8.count, 2_000)) / across).rounded(.up)
        let time = isTimed(path.row, in: lines) ? Self.gap + font.lineHeight * 0.65 : 0
        return time + max(40, 18 + down * font.lineHeight) + Self.gap
    }
}

/// Tells the height the table gives it, also when it is never on the screen:
/// at a new message the table asks for them all again, and another answer
/// would move what is under the person's finger.
private final class MessageCell: UITableViewCell {
    var measured: ((CGFloat) -> Void)?

    override func systemLayoutSizeFitting(_ target: CGSize, withHorizontalFittingPriority across: UILayoutPriority,
                                          verticalFittingPriority down: UILayoutPriority) -> CGSize {
        let size = super.systemLayoutSizeFitting(target, withHorizontalFittingPriority: across, verticalFittingPriority: down)
        measured?(size.height)
        return size
    }
}
