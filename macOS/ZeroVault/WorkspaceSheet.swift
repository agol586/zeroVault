#if os(macOS)
import SwiftUI

struct WorkspaceSheet: View {
    let panel: Panel
    @ObservedObject var workspace: Workspace
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var bodyText = ""
    @State private var sourceKey: String?
    @State private var snapshotID: UUID?
    @FocusState private var nameFocused: Bool
    @State private var preview = false

    private var sources: [String] {
        var seen = Set<String>()
        return workspace.library.snapshots.map(\.vault.name)
            .filter { seen.insert(DemoLibrary.nameKey($0)).inserted }
            .sorted { $0.localizedStandardCompare($1) == .orderedAscending }
    }
    private var selectedSource: String? {
        if let sourceKey { return sourceKey }
        let current = DemoLibrary.nameKey(workspace.vault.name)
        return sources.contains { DemoLibrary.nameKey($0) == current } ? current : sources.first.map(DemoLibrary.nameKey)
    }
    private var versions: [Snapshot] {
        workspace.library.snapshots.filter { DemoLibrary.nameKey($0.vault.name) == selectedSource }
            .sorted { $0.createdAt > $1.createdAt }
    }
    private var snapshot: Snapshot? { versions.first { $0.id == snapshotID } ?? versions.first }
    private var lockedDestination: Vault? {
        guard preview, let snapshot, case let .locked(index) = workspace.library.destination(for: snapshot) else { return nil }
        return workspace.library.vaults[index]
    }
    private var target: Vault? {
        switch panel {
        case let .note(id), let .backup(id), let .sign(id, _):
            workspace.library.vaults.first { $0.id == id }
        default: nil
        }
    }
    private var title: String {
        switch panel {
        case .create: "新建保险箱"
        case .note: "新建安全笔记"
        case .backup: "备份「" + (target?.name ?? "") + "」"
        case .restore: preview ? "确认恢复目标" : "按名称恢复备份"
        case .sign: "SSH 签名请求"
        }
    }
    private var confirmLabel: String {
        switch panel {
        case .note: return "保存到「" + (target?.name ?? "") + "」"
        case .sign: return "允许本次模拟签名"
        case .backup: return "生成备份"
        case .create: return "创建"
        case .restore:
            guard preview, let snapshot else { return "查看预览" }
            switch workspace.library.destination(for: snapshot) {
            case .locked: return "解锁目标箱"
            case .new: return "恢复为「" + snapshot.vault.name + "」"
            case .other: return "恢复为独立保险箱"
            case let .merge(index, missing): return missing.isEmpty ? "完成" : "合并到「" + workspace.library.vaults[index].name + "」"
            }
        }
    }
    private var valid: Bool {
        switch panel {
        case .create: return workspace.library.nameError(name) == nil
        case .note: return target?.locked == false && !name.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        case .backup, .sign: return target?.locked == false
        case .restore:
            guard let snapshot else { return false }
            if !preview { return true }
            switch workspace.library.destination(for: snapshot) {
            case .new: return true
            case .other: return workspace.library.nameError(name) == nil
            case .merge: return true
            case .locked: return false
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text(title).font(.title2.bold())
            Form {
                switch panel {
                case .create:
                    nameField
                    Text("箱名创建后固定。").foregroundStyle(.secondary)
                case .note:
                    LabeledContent("目标保险箱", value: target?.name ?? "")
                    TextField("标题", text: $name)
                    TextField("正文", text: $bodyText, axis: .vertical).lineLimit(3...7)
                case .backup:
                    LabeledContent("来源保险箱", value: target?.name ?? "")
                    LabeledContent("条目数量", value: String(target?.items.count ?? 0))
                    Text("此示例快照仅保留到退出应用。恢复时按来源箱名选择版本。")
                        .foregroundStyle(.secondary)
                case .sign(_, let itemID):
                    LabeledContent("请求进程", value: "/usr/bin/ssh（示例）")
                    LabeledContent("保险箱", value: target?.name ?? "")
                    LabeledContent("密钥", value: target?.items.first { $0.id == itemID }?.title ?? "")
                    Text("仅演示一次授权，不调用私钥。").foregroundStyle(.secondary)
                case .restore:
                    if !preview {
                        Picker("来源保险箱", selection: Binding(get: { selectedSource }, set: {
                            sourceKey = $0
                            snapshotID = nil
                            name = ""
                        })) {
                            ForEach(sources, id: \.self) { Text($0).tag(Optional(DemoLibrary.nameKey($0))) }
                        }
                        Picker("备份版本", selection: Binding(get: { snapshot?.id }, set: { snapshotID = $0 })) {
                            ForEach(versions) { version in
                                Text(version.createdAt.formatted(date: .abbreviated, time: .shortened) + " · " + version.label)
                                    .tag(Optional(version.id))
                            }
                        }
                    } else if let snapshot {
                        LabeledContent("备份来源", value: snapshot.vault.name + " · " + snapshot.label)
                        LabeledContent("备份时间") { Text(snapshot.createdAt, format: .dateTime.year().month().day().hour().minute()) }
                        Divider()
                        switch workspace.library.destination(for: snapshot) {
                        case .new:
                            LabeledContent("恢复到新保险箱", value: snapshot.vault.name)
                            Text("将恢复全部 " + String(snapshot.vault.items.count) + " 个条目。新保险箱初始为锁定状态。")
                        case .other:
                            Text("本机已有另一个同名保险箱。请为独立副本取一个新名称，原箱会保留。")
                            nameField
                        case let .locked(index):
                            let vault = workspace.library.vaults[index]
                            Text("先解锁「" + vault.name + "」，再核对合并内容。")
                            DemoUnlockControls(vault: vault, workspace: workspace).id(vault.id)
                        case let .merge(index, missing):
                            LabeledContent("合并到本机保险箱", value: workspace.library.vaults[index].name)
                            LabeledContent("将新增", value: String(missing.count))
                            LabeledContent("已有条目（保留本机版本）", value: String(snapshot.vault.items.count - missing.count))
                            if missing.isEmpty { Text("这份备份中的条目均已存在。").foregroundStyle(.secondary) }
                        }
                    }
                }
            }
            HStack {
                if preview {
                    Button("上一步") { preview = false }
                    Spacer()
                } else { Spacer() }
                Button("取消") { dismiss() }.keyboardShortcut(.cancelAction)
                if lockedDestination == nil {
                    Button(confirmLabel, action: submit).keyboardShortcut(.defaultAction).disabled(!valid)
                }
            }
        }.textFieldStyle(.roundedBorder).padding(24).frame(width: 470)
    }
    @ViewBuilder private var nameField: some View {
        TextField("保险箱名称", text: $name).focused($nameFocused)
        if !name.isEmpty, let error = workspace.library.nameError(name) {
            Text(error).foregroundStyle(.red)
        }
    }
    private func submit() {
        guard valid else { return }
        let cleanName = name.trimmingCharacters(in: .whitespacesAndNewlines)
        switch panel {
        case .create:
            let box = Vault(name: cleanName)
            workspace.library.vaults.append(box)
            workspace.selectVault(box.id)
        case let .note(id):
            guard let i = workspace.library.vaults.firstIndex(where: { $0.id == id && !$0.locked }) else { return }
            let item = Asset(kind: .note, title: cleanName, subtitle: "安全笔记", note: bodyText)
            workspace.library.vaults[i].items.append(item)
            workspace.selectVault(id)
            workspace.showItem(item.id)
        case .backup:
            guard let target else { return }
            let label = "本机快照 " + String(workspace.library.snapshots.count + 1)
            workspace.library.snapshots.insert(Snapshot(vault: target, label: label), at: 0)
            workspace.feedback = "已生成「" + target.name + "」的示例备份"
        case .restore:
            guard let snapshot else { return }
            if !preview {
                preview = true
                if case .other = workspace.library.destination(for: snapshot) {
                    nameFocused = true
                }
                return
            }
            guard let id = workspace.library.restore(snapshot, alias: cleanName) else { return }
            workspace.selectVault(id)
            workspace.feedback = "已核对并恢复到「" + workspace.vault.name + "」"
        case .sign:
            workspace.feedback = "已确认本次模拟签名"
        }
        dismiss()
    }
}

#endif
