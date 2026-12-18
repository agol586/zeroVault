#if os(macOS)
import SwiftUI
import VaultCore

struct SharedVaultViews: View {
    @ObservedObject var model: VaultWorkspace
    @ObservedObject var shared: SharedVaultWorkspace
    @ObservedObject private var panel = CloudKitSharingPanel.shared
    @Environment(\.dismiss) private var dismiss
    @Environment(\.scenePhase) private var phase
    @State private var confirmDevice: (vault: SharedRegistration, device: UUID)?
    @State private var confirmStop: SharedRegistration?
    @State private var confirmRecovery: UUID?
    @State private var selectedNote: UUID?
    @State private var showApproval = false

    private var record: SharedRegistration? { shared.registrations.first { $0.id == shared.selectedID } }
    private var joining: [SharedVaultRef] {
        shared.accepted.filter { ref in !shared.registrations.contains { $0.id == ref.id } }
    }
    private var notes: [Revision] {
        model.groups.compactMap { group in
            guard group.versions.count == 1, let head = group.versions.first, head.value?.kind == .sharedNote else { return nil }
            return head
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VaultHeading(title: L("共享保险箱"), subtitle: model.session?.box.name ?? "", symbol: "person.2")
            Form {
                if model.sharedCloud == nil { Text(L("此构建无法使用 iCloud。")) }
                if let pending = panel.pending {
                    Section(panel.pendingCount > 1 ? L("待处理的 iCloud 邀请（%d）", panel.pendingCount) : L("收到 iCloud 邀请")) {
                        Text(verbatim: pending.recordID.zoneID.zoneName)
                            .font(.caption.monospaced()).textSelection(.enabled)
                        Text(L("将邀请关联到当前已解锁的个人箱，再与所有者核对配对码。获批的设备可以读取已有共享历史。"))
                        Button(L("接受系统邀请")) { shared.accept(pending, model: model) }
                            .disabled(model.sharedCloud == nil)
                            .accessibilityIdentifier("sharing.accept")
                        Button(L("忽略此邀请")) { panel.dismissInvitation(pending.id) }
                    }
                }
                Group {
                    Section {
                        Picker(L("选择共享保险箱"), selection: Binding(get: { shared.selectedID }, set: { shared.select($0, model: model) })) {
                            Text(L("创建或加入")).tag(nil as UUID?)
                            ForEach(shared.registrations, id: \.id) { entry in
                                Text(L(entry.role == .owner ? "我管理的箱 %@" : "只读箱 %@", short(entry.id))).tag(Optional(entry.id))
                            }
                            ForEach(joining, id: \.id) { ref in
                                Text(L("待配对的箱 %@", short(ref.id))).tag(Optional(ref.id))
                            }
                        }.accessibilityIdentifier("sharing.selection")
                    }
                    if let record {
                        Section {
                            VaultIdentifier(L("共享箱 ID"), record.id)
                            if record.role == .viewer {
                                VaultIdentifier(L("这台 Mac 的设备 ID"), record.device.deviceID)
                            }
                        }
                        if record.role == .owner { owner(record) } else { viewer(record) }
                    } else if let ref = joining.first(where: { $0.id == shared.selectedID }) {
                        Section(L("核对所有者身份")) {
                            VaultIdentifier(L("共享箱 ID"), ref.id)
                            Text(L("获批后，这台 Mac 可以读取已有共享历史。请粘贴所有者提供的邀请，并通过可信通话核对 20 位码。"))
                            SharedPairingEntryView(title: L("所有者的配对邀请"), submitTitle: L("核验并登记这台 Mac")) { payload, code in
                                _ = try SharedPairing.acceptInvite(payload, code: code)
                                shared.join(ref, payload: payload, code: code, model: model)
                            }.id(ref.id.uuidString + shared.pairingCompleted.uuidString)
                        }
                    } else {
                        Section(L("管理共享箱")) {
                            Text(L("在这台 Mac 上创建私有只读共享箱，再邀请其他人读取你选择的安全笔记。"))
                            Button(L("创建只读共享箱")) { shared.create(model) }.accessibilityIdentifier("sharing.create")
                        }
                        Section(L("加入共享箱")) {
                            Text(L("先使用受邀的 Apple ID 打开 iCloud 邀请。已接受的邀请可在这里找回并配对。"))
                            Button(L("查找已接受的邀请")) { shared.discover(model) }.accessibilityIdentifier("sharing.discover")
                            ForEach(joining, id: \.id) { ref in
                                Button(L("配对共享箱 %@", short(ref.id))) { shared.select(ref.id, model: model) }
                            }
                        }
                    }
                }.disabled(model.sharedCloud == nil)
                if shared.selectedID == nil, !shared.recoveryIDs.isEmpty {
                    Section(L("旧 Mac 的共享箱")) {
                        Text(L("从个人备份恢复后，可核验并停止旧箱的云端分享。要重新发布，请在这台 Mac 新建共享箱。"))
                        ForEach(shared.recoveryIDs, id: \.self) { id in
                            Button(L("核验旧分享 %@", short(id))) { shared.recover(id, stop: false, model: model) }
                        }
                        if let id = shared.confirmedRecovery {
                            Button(L("停止已核验的旧分享 %@…", short(id)), role: .destructive) { confirmRecovery = id }
                        }
                    }.disabled(model.sharedCloud == nil)
                }
                if shared.selectedID == nil, !shared.cacheIDs.isEmpty {
                    Section(L("本机只读缓存")) {
                        Text(L("可离线清除已下载的密文。设备资格和已核验的目录进度会保留。"))
                        ForEach(shared.cacheIDs, id: \.self) { id in
                            Button(L("清除本机缓存 %@", id.uuidString)) { shared.clearCache(id, model: model) }
                        }
                    }
                }
            }
            .formStyle(.grouped)
            .disabled(shared.busy || model.busy)
            if let failure = shared.failure ?? (record?.id == panel.managedVaultID ? panel.panelError : nil) {
                HStack {
                    Label(failure, systemImage: "exclamationmark.triangle").foregroundStyle(VaultPalette.danger)
                    Spacer()
                    Button(L("重新载入共享箱")) { shared.reload(model) }
                        .disabled(shared.busy || model.sharedCloud == nil)
                }
            } else if let status = shared.status {
                Text(status).accessibilityIdentifier("sharing.status")
            }
            HStack {
                if shared.busy { ProgressView().controlSize(.small); Text(L("正在核验共享状态…")) }
                Spacer()
                Button(L("完成")) { dismiss() }.keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(minWidth: 460, idealWidth: 550, minHeight: 430, idealHeight: 550)
        .task(id: model.iCloudAccountGeneration) { shared.load(model) }
        .onChange(of: shared.selectedID) { _, _ in
            showApproval = false
            selectedNote = nil
            confirmDevice = nil
            confirmStop = nil
        }
        .onChange(of: phase, initial: true) { _, state in shared.foreground(state == .active, model: model) }
        .onChange(of: panel.panelChanged) { _, change in shared.panelDidChange(vault: change?.vaultID, model: model) }
        .alert(L("移出这台设备？"), isPresented: Binding(get: { confirmDevice != nil }, set: { if !$0 { confirmDevice = nil } }),
               presenting: confirmDevice) { target in
            Button(L("移出设备"), role: .destructive) { shared.revoke(target.vault, device: target.device, model: model) }
            Button(L("取消"), role: .cancel) {}
        } message: { target in
            Text(L("设备 %@ 将失去后续笔记的解密权限。它可能已保存旧内容。Apple ID 的云端权限需要单独管理。", target.device.uuidString))
        }
        .alert(L("停止旧箱的云端分享？"), isPresented: Binding(get: { confirmRecovery != nil }, set: { if !$0 { confirmRecovery = nil } }),
               presenting: confirmRecovery) { id in
            Button(L("停止 iCloud 分享"), role: .destructive) {
                shared.recover(id, stop: true, model: model)
            }
            Button(L("取消"), role: .cancel) {}
        } message: { id in
            Text(L("所有受邀账号将失去旧箱 %@ 的云端访问权限。请按需轮换已共享的凭据。", id.uuidString))
        }
        .alert(L("停止共享此保险箱？"), isPresented: Binding(get: { confirmStop != nil }, set: { if !$0 { confirmStop = nil } }),
               presenting: confirmStop) { record in
            Button(L("停止 iCloud 分享"), role: .destructive) { shared.stop(record, model: model) }
            if record.canManageParticipants {
                Button(L("打开系统面板")) { shared.manage(record, model: model) }
            }
            Button(L("取消"), role: .cancel) {}
        } message: { record in
            Text(L("共享箱 ID") + " " + record.id.uuidString + "\n\n" + L("所有参与者将失去云端访问权限。发布会暂停，直到 iCloud 确认停止共享。个人原件和云端区域会保留。"))
        }
    }

    @ViewBuilder private func owner(_ entry: SharedRegistration) -> some View {
        if entry.retirement == .retired {
            Section { Label(L("共享箱已退役"), systemImage: "archivebox") }
        } else if entry.retirement == .pending {
            Section(L("发布已暂停")) {
                Text(L("复查系统面板中的更改。分享已经停止时，确认后将退役此箱。"))
                Button(L("复查云端分享状态")) { shared.reconcile(entry, action: .inspect, model: model) }
                Button(L("分享仍有效时继续发布")) { shared.reconcile(entry, action: .resume, model: model) }
                if entry.canManageParticipants {
                    Button(L("重新打开系统管理面板")) { shared.manage(entry, model: model) }
                }
                stopButton(entry)
            }
        } else if entry.progressUnavailable || (entry.pendingAction == nil && !entry.members.contains(entry.device.deviceID)) {
            Section(L("无法核验本机发布进度")) {
                Text(L("已暂停邀请和写入。你仍可停止这个箱的云端分享。"))
                stopButton(entry)
            }
        } else if let action = entry.pendingAction {
            Section(action.title) {
                switch action {
                case .approval(let device), .removal(let device):
                    VaultIdentifier(L("只读设备"), device)
                case .creation, .note:
                    EmptyView()
                }
                Text(L("复查上次提交，继续发布同一份密文。"))
                Button(L("核对并重试")) { shared.retry(entry, model: model) }.accessibilityIdentifier("sharing.retry")
                stopButton(entry)
            }
        } else {
            Section(L("账号邀请")) {
                Button(L("邀请或管理 Apple ID…")) { shared.manage(entry, model: model) }
                    .accessibilityIdentifier("sharing.accounts")
                Text(L("系统面板管理私有只读邀请。完成后复查云端状态，并继续发布。"))
                DisclosureGroup(L("给对方的配对邀请")) {
                    if let payload = try? SharedPairing.encode(entry.invite) {
                        SharedPairingCodeView(payload: payload, checkCode: SharedPairing.checkCode(entry.invite))
                    }
                }
            }
            Section(L("已授权设备")) {
                ForEach(entry.members, id: \.self) { device in
                    HStack {
                        VaultIdentifier(device == entry.device.deviceID ? L("本机（所有者）") : L("只读设备"), device)
                        Spacer()
                        if device != entry.device.deviceID {
                            Button(L("移出设备…"), role: .destructive) { confirmDevice = (entry, device) }
                                .accessibilityLabel(L("移出设备 %@", device.uuidString))
                        }
                    }
                }
                DisclosureGroup(L("批准新设备"), isExpanded: $showApproval) {
                    Text(L("请粘贴对方 Mac 的设备公钥，并核对设备码。批准后，该设备可以读取已有和后续的共享内容。"))
                    SharedPairingEntryView(title: L("设备公钥"), submitTitle: L("核验并批准这台设备")) { payload, code in
                        _ = try SharedPairing.acceptDevice(payload, code: code)
                        shared.approve(entry, payload: payload, code: code, model: model)
                    }.id(entry.id.uuidString + shared.pairingCompleted.uuidString)
                }
            }
            Section(L("从个人箱复制安全笔记")) {
                Text(L("原件保留在个人箱。此后对原件的编辑不会自动发布。"))
                SharedNoteDraft(model: model) { selectedNote = $0 }
                if !notes.isEmpty {
                    SharedNotePicker(notes: notes, selection: $selectedNote)
                    if let note = notes.first(where: { $0.id == selectedNote }), let value = note.value {
                        DisclosureGroup(L("预览要发布的正文")) {
                            Text(verbatim: value.secret)
                        }.id(note.id)
                    }
                    Button(L("复制并发布")) {
                        if let note = notes.first(where: { $0.id == selectedNote }) {
                            selectedNote = nil
                            shared.publish(entry, note: note, model: model)
                        }
                    }.disabled(!notes.contains { $0.id == selectedNote })
                }
            }
            Section { stopButton(entry) }
        }
    }

    private func stopButton(_ entry: SharedRegistration) -> some View {
        Button(L("停止共享…"), role: .destructive) { confirmStop = entry }
    }

    @ViewBuilder private func viewer(_ entry: SharedRegistration) -> some View {
        Section(L("在线只读访问")) {
            Button(L("在线核验并刷新")) { shared.refresh(entry, model: model) }.accessibilityIdentifier("sharing.refresh")
            switch shared.viewer {
            case .pendingApproval:
                Label(L("等待所有者批准这台 Mac"), systemImage: "clock")
            case .removed:
                Label(L("所有者已移出这台 Mac"), systemImage: "person.crop.circle.badge.minus")
            case .available:
                let notes = shared.viewer?.availableNotes ?? []
                if notes.isEmpty { Text(L("共享箱中尚无安全笔记。")) }
                ForEach(notes) { revision in
                    if let note = revision.value {
                        DisclosureGroup(note.title) {
                            Text(verbatim: note.secret)
                            Button(L("复制笔记内容")) { shared.copyNote(revision.id, in: entry.id, model: model) }
                        }
                    }
                }
            case nil:
                if shared.clearedCacheID == entry.id {
                    Text(L("本机共享缓存已清除。在线核验并刷新可重新下载。"))
                } else if !shared.busy {
                    Text(L("暂不可访问。请在线核验共享状态。"))
                }
            }
        }
        Section {
            DisclosureGroup(L("本机公钥与设备码")) {
                if let payload = try? SharedPairing.encode(entry.device) {
                    SharedPairingCodeView(payload: payload, checkCode: SharedPairing.checkCode(entry.device))
                }
            }
            Button(L("清除本机共享缓存")) { shared.clearCache(entry.id, model: model) }
                .disabled(shared.clearedCacheID == entry.id)
        }
    }

    private func short(_ id: UUID) -> String { String(id.uuidString.prefix(8)) }
}

private extension SharedPendingAction {
    var title: String {
        switch self {
        case .creation: L("等待确认共享箱创建")
        case .approval: L("等待确认设备批准")
        case .removal: L("等待确认设备移出")
        case .note: L("等待确认笔记发布")
        }
    }
}

private struct SharedNoteDraft: View {
    @ObservedObject var model: VaultWorkspace
    let saved: (UUID) -> Void
    @State private var expanded = false
    @State private var name = ""
    @State private var bodyText = ""

    var body: some View {
        DisclosureGroup(L("新建共享笔记草稿"), isExpanded: $expanded) {
            TextField(L("名称"), text: $name).vaultPlainTextInput()
            TextField(L("正文"), text: $bodyText, axis: .vertical)
                .lineLimit(3...8).vaultPlainTextInput().privacySensitive()
            Button(L("保存到个人箱")) {
                guard model.canModifyEntries, let session = model.session, model.recordActivity() else { return }
                let draft = Entry(kind: .sharedNote, title: name, secret: bodyText)
                let item = UUID()
                model.runEntryEdit(session: session) { store in
                    try await store.save(draft, item: item, parents: [], session: session)
                } onSuccess: {
                    expanded = false
                    name = ""
                    bodyText = ""
                    if let row = model.heads.first(where: { $0.item == item }) { saved(row.id) }
                }
            }
            .disabled(!model.canModifyEntries || [name, bodyText].contains { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty })
            if let error = model.error { Text(error).foregroundStyle(VaultPalette.danger) }
        }
        .onChange(of: [name, bodyText]) { _, _ in _ = model.recordActivity() }
    }
}

struct SharedNotePicker: View {
    let notes: [Revision]
    @Binding var selection: UUID?

    var body: some View {
        let byTitle = Dictionary(grouping: notes) { $0.value?.title ?? "" }
        Picker(L("安全笔记"), selection: $selection) {
            Text(L("选择笔记")).tag(nil as UUID?)
            ForEach(notes) { note in
                let title = note.value?.title ?? ""
                let duplicate = (byTitle[title]?.count ?? 0) > 1
                Text(verbatim: duplicate ? "\(title) · \(note.item.uuidString)" : title)
                    .tag(Optional(note.id))
            }
        }
    }
}

#endif
