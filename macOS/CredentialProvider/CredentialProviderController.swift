import SwiftUI
import AuthenticationServices
import LocalAuthentication
import VaultCore

struct ProviderChoice {
    let title: String
    let action: () -> Void
}
struct ProviderPicker: View {
    let title: String
    let detail: String?
    let choices: [ProviderChoice]
    let authenticating: Bool
    let cancel: () -> Void

    private var message: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(title).font(.title3.weight(.semibold)).accessibilityAddTraits(.isHeader)
            if let detail { Text(detail).foregroundStyle(.secondary) }
            if authenticating {
                HStack {
                    ProgressView().controlSize(.small)
                    Text(L("正在验证身份")).foregroundStyle(.secondary)
                }
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Label("ZeroVault", systemImage: "lock.shield").font(.subheadline).foregroundStyle(.secondary)
            if choices.isEmpty {
                ViewThatFits(in: .vertical) {
                    message.fixedSize(horizontal: false, vertical: true)
                    ScrollView { message }
                }
                Spacer(minLength: 0)
            } else {
                message
                List(choices.indices, id: \.self) { index in
                    Button(action: choices[index].action) {
                        HStack(spacing: 10) {
                            Image(systemName: "key").foregroundStyle(.tint).accessibilityHidden(true)
                            Text(choices[index].title).multilineTextAlignment(.leading)
                            Spacer()
                            Image(systemName: "chevron.forward").font(.caption).foregroundStyle(.secondary).accessibilityHidden(true)
                        }.frame(maxWidth: .infinity, minHeight: 44).contentShape(Rectangle())
                    }.buttonStyle(.plain)
                }
            }
            Divider()
            HStack {
                Spacer()
                Button(choices.isEmpty && !authenticating ? L("关闭") : L("取消"), action: cancel)
                    .keyboardShortcut(.cancelAction)
            }
        }
        .padding(20)
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        #if os(macOS)
        .background(Color(nsColor: .windowBackgroundColor))
        #endif
    }
}

#if os(macOS)
private final class PickerContainer: NSView {
    static let size = NSSize(width: 392, height: 268)
    override var intrinsicContentSize: NSSize { Self.size }
}
#endif

@MainActor final class CredentialProviderController: ASCredentialProviderViewController {
    private var cancelOperation: (() -> Void)?
    private var generation = UUID()
    #if os(iOS)
    private var host: UIHostingController<ProviderPicker>?
    #endif

    override func loadView() {
        #if os(macOS)
        // The AutoFill host can measure the extension before delivering its request.
        let container = PickerContainer(frame: NSRect(origin: .zero, size: PickerContainer.size))
        NSLayoutConstraint.activate([
            container.widthAnchor.constraint(greaterThanOrEqualToConstant: 352),
            container.heightAnchor.constraint(greaterThanOrEqualToConstant: 224)
        ])
        view = container
        preferredContentSize = PickerContainer.size
        #else
        self.view = UIView()
        #endif
    }
    func showChoices(_ title: String, _ choices: [ProviderChoice], detail: String? = nil) {
        invalidateRequest()
        let token = generation
        show(title, choices.map { choice in
            ProviderChoice(title: choice.title) { [weak self] in
                guard let self, generation == token else { return }
                choice.action()
            }
        }, detail: detail)
    }
    private func show(_ title: String, _ choices: [ProviderChoice], detail: String? = nil, authenticating: Bool = false,
                      dismissingWith code: ASExtensionError.Code = .userCanceled) {
        let token = generation
        let picker = ProviderPicker(title: title, detail: detail, choices: choices, authenticating: authenticating) { [weak self] in
            guard let self, generation == token else { return }
            cancel(code)
        }
        #if os(macOS)
        view.subviews.forEach { $0.removeFromSuperview() }
        let content = NSHostingView(rootView: picker)
        // The container owns sizing across empty, list, and authentication states.
        content.sizingOptions = []
        #else
        host?.willMove(toParent: nil)
        host?.view.removeFromSuperview()
        host?.removeFromParent()
        let controller = UIHostingController(rootView: picker)
        host = controller
        addChild(controller)
        let content = controller.view!
        #endif
        content.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(content)
        NSLayoutConstraint.activate([content.leadingAnchor.constraint(equalTo: view.leadingAnchor), content.trailingAnchor.constraint(equalTo: view.trailingAnchor),
                                     content.topAnchor.constraint(equalTo: view.topAnchor), content.bottomAnchor.constraint(equalTo: view.bottomAnchor)])
        #if os(iOS)
        controller.didMove(toParent: self)
        #endif
    }
    #if os(macOS)
    override func viewWillDisappear() {
        super.viewWillDisappear()
        invalidateRequest()
    }
    #else
    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        invalidateRequest()
    }
    #endif
    private func invalidateRequest() {
        generation = UUID()
        cancelOperation?()
        cancelOperation = nil
    }
    private func cancel(_ code: ASExtensionError.Code) {
        invalidateRequest()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }
    private func store() throws -> ProviderStore {
        guard let store = try ProviderStore.configured() else { throw VaultError.keychain }
        return store
    }
    func perform<T: Sendable>(reason: String,
                               operation: @escaping @Sendable (LAContext) async throws -> T,
                               onFailure: ((Error) -> Void)? = nil,
                               completion: @escaping (T) -> Void) {
        invalidateRequest()
        let context = LAContext(), token = generation
        context.localizedReason = reason
        show(reason, [], authenticating: true)
        let worker = Task.detached {
            try Task.checkCancellation()
            return try await operation(context)
        }
        cancelOperation = {
            worker.cancel()
            context.invalidate()
        }
        Task {
            let result = await worker.result
            guard generation == token else { return }
            cancelOperation = nil
            context.invalidate()
            switch result {
            case .success(let value):
                completion(value)
            case .failure(let error):
                if (error as? LAError)?.code == .userCancel { cancel(.userCanceled) }
                else if let onFailure { onFailure(error) }
                else { cancel(.failed) }
            }
        }
    }
    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        cancel(.userInteractionRequired)
    }
    private func domains(_ services: [ASCredentialServiceIdentifier]) -> Set<String> {
        Set(services.compactMap {
            let host = $0.type == .domain ? $0.identifier : URLComponents(string: $0.identifier)?.host
            return host.flatMap { try? CredentialDomain.normalize($0) }
        })
    }
    func showAutoFillSetup() {
        showChoices(L("请先在 ZeroVault 为保险箱启用系统填充"), [],
                    detail: L("关闭此窗口，在 ZeroVault 中创建或解锁保险箱。打开“系统支持情况”，为此保险箱启用自动填充。"))
    }

    func showCredentials(_ choices: [ProviderChoice]) {
        if choices.isEmpty {
            showChoices(L("没有已授权的匹配凭据"), [], detail: L("请在 ZeroVault 中确认保险箱已启用系统填充，并检查条目的网站域名。"))
        } else {
            showChoices(L("选择要使用的凭据"), choices)
        }
    }
    private func choices(_ services: [ASCredentialServiceIdentifier], kind: ProviderIdentity.Kind,
                         parameters: ASPasskeyCredentialRequestParameters? = nil) {
        do {
            let store = try store(), hosts = domains(services)
            let rows = try store.identities().filter { row in
                if let p = parameters, row.kind == .passkey {
                    return row.domain == p.relyingPartyIdentifier && (p.allowedCredentials.isEmpty || row.credentialID.map(p.allowedCredentials.contains) == true)
                }
                return row.kind == kind && (services.isEmpty || hosts.contains(row.domain))
            }
            if rows.isEmpty, try store.boxes().isEmpty {
                showAutoFillSetup()
                return
            }
            showCredentials(rows.map { row in
                let parts = [row.domain, row.user, row.box.name].filter { !$0.isEmpty }
                let kind = row.kind == .passkey ? L("通行密钥") : L("密码")
                let title = (parameters == nil ? parts : [kind] + parts).joined(separator: " · ")
                return ProviderChoice(title: title) { [weak self] in
                    guard let self else { return }
                    self.provide(row, store: store, hash: parameters?.clientDataHash)
                }
            })
        } catch { cancel(.failed) }
    }
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) { choices(serviceIdentifiers, kind: .login) }
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier], requestParameters: ASPasskeyCredentialRequestParameters) {
        choices(serviceIdentifiers, kind: .login, parameters: requestParameters)
    }
    @available(macOS 15, iOS 18, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) { choices(serviceIdentifiers, kind: .totp) }
    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        direct(credentialIdentity, hash: nil)
    }
    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        direct(credentialRequest.credentialIdentity, hash: (credentialRequest as? ASPasskeyCredentialRequest)?.clientDataHash)
    }
    private func direct(_ identity: any ASCredentialIdentity, hash: Data?) {
        do {
            let store = try store()
            guard let row = try store.identities().first(where: { $0.id == identity.recordIdentifier }) else { cancel(.credentialIdentityNotFound); return }
            if let passkey = identity as? ASPasskeyCredentialIdentity {
                guard row.kind == .passkey, row.domain == passkey.relyingPartyIdentifier,
                      row.credentialID == passkey.credentialID, row.userHandle == passkey.userHandle else { throw VaultError.changed }
            } else {
                guard domains([identity.serviceIdentifier]).contains(row.domain) else { throw VaultError.changed }
                if let login = identity as? ASPasswordCredentialIdentity {
                    guard row.kind == .login && row.user == login.user else { throw VaultError.changed }
                } else if #available(macOS 15, iOS 18, *), identity is ASOneTimeCodeCredentialIdentity, row.kind == .totp {}
                else { throw VaultError.changed }
            }
            provide(row, store: store, hash: hash)
        } catch { cancel(.credentialIdentityNotFound) }
    }
    private func provide(_ row: ProviderIdentity, store: ProviderStore, hash: Data?) {
        let reason = L("为 %@ 使用「%@」中的 %@", row.domain, row.box.name, row.user)
        if row.kind == .passkey {
            guard let hash, let userHandle = row.userHandle, let credentialID = row.credentialID else {
                cancel(.failed); return
            }
            perform(reason: reason, operation: { try store.assertion(row, clientDataHash: hash, context: $0) }) { assertion in
                self.extensionContext.completeAssertionRequest(using: .init(userHandle: userHandle, relyingParty: row.domain,
                    signature: assertion.signature, clientDataHash: hash, authenticatorData: assertion.authData, credentialID: credentialID), completionHandler: nil)
            }
            return
        }
        perform(reason: reason, operation: { try store.value(row, context: $0) }) { entry in
            do {
                switch row.kind {
                case .login: self.extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: entry.username, password: entry.secret), completionHandler: nil)
                case .totp:
                    if #available(macOS 15, iOS 18, *), let raw = entry.otp {
                        let code = try TimeCode(raw).code(at: .now)
                        self.extensionContext.completeOneTimeCodeRequest(using: .init(code: code), completionHandler: nil)
                    } else { self.cancel(.failed) }
                default: self.cancel(.failed)
                }
            } catch { self.cancel(.failed) }
        }
    }
    func performPasskeyRegistration<T: Sendable>(reason: String,
                                                authenticationStatus: @escaping () -> DeviceBiometricsStatus = {
                                                    VaultStore.localAuthenticationStatus
                                                },
                                                operation: @escaping @Sendable (LAContext) async throws -> T,
                                                completion: @escaping (T) -> Void) {
        let status = authenticationStatus()
        guard status == .available else {
            showPasskeyRegistrationFailure(status)
            return
        }
        perform(reason: reason, operation: operation, onFailure: { [weak self] _ in
            self?.showPasskeyRegistrationFailure(authenticationStatus())
        }, completion: completion)
    }

    private func showPasskeyRegistrationFailure(_ status: DeviceBiometricsStatus) {
        let detail: String
        switch status {
        case .available: detail = L("请关闭此窗口，然后在网站重新发起通行密钥注册。")
        case .notEnrolled: detail = L("请先在系统设置中录入 Touch ID 或 Face ID。")
        case .lockedOut: detail = L("请先在系统中解除生物识别锁定，再重试。")
        case .unavailable:
            #if os(macOS)
            detail = L("macOS 暂时无法验证设备所有者。请确认 Mac 登录密码可用后重试。")
            #else
            detail = L("当前设备无法使用 Touch ID 或 Face ID。")
            #endif
        }
        invalidateRequest()
        show(L("无法保存通行密钥"), [], detail: detail, dismissingWith: .failed)
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity,
              request.clientDataHash.count == 32 else { cancel(.failed); return }
        let offered = request.supportedAlgorithms.map(\.rawValue)
        guard let algorithm = PasskeyAlgorithm.preferred(from: offered, hardwareBound: false) else {
            cancel(.failed)
            return
        }
        do {
            let store = try store()
            let availability = try store.passkeyRegistrationAvailability()
            guard availability.hasAnyBox else { showAutoFillSetup(); return }
            let boxes = availability.boxes
            let needsReauthorization = availability.needsDeviceReauthorization
            guard !boxes.isEmpty else {
                if needsReauthorization {
                    invalidateRequest()
                    show(L("无法保存通行密钥"), [],
                         detail: L("请在 ZeroVault 的保险箱设置中重新登记系统填充，以启用 Mac 登录密码验证。"),
                         dismissingWith: .failed)
                } else { showAutoFillSetup() }
                return
            }
            let detail = needsReauthorization
                ? L("部分已登记系统填充的保险箱需要在 ZeroVault 设置中重新登记，以启用 Mac 登录密码验证。")
                : nil
            var excluded = Set<Data>()
            if #available(macOS 15, iOS 18, *) { excluded = Set((request.excludedCredentials ?? []).map(\.credentialID)) }
            let excludedIDs = excluded, rp = identity.relyingPartyIdentifier, user = identity.userName, handle = identity.userHandle
            showChoices(L("为 %@ 选择保险箱", rp), boxes.map { box in
                ProviderChoice(title: L("%@ · %@ · %@", box.name, L("软件通行密钥"), algorithm.displayName)) { [weak self] in
                    guard let self else { return }
                    self.performPasskeyRegistration(reason: L("为 %@ 的 %@ 创建通行密钥", rp, user), operation: { context in
                        #if os(macOS)
                        guard try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: context.localizedReason)
                        else { throw VaultError.authentication }
                        #endif
                        return try store.registrationResponse(box: box, rp: rp, user: user, handle: handle, excluding: excludedIDs,
                                                              context: context, hardwareBound: false, algorithm: algorithm)
                    }) { response in
                        let credential = ASPasskeyRegistrationCredential(relyingParty: rp, clientDataHash: request.clientDataHash,
                                                                         credentialID: response.credentialID, attestationObject: response.attestation)
                        let generation = self.generation
                        Task {
                            try? await store.updateSystemIdentities()
                            guard self.generation == generation else { return }
                            self.extensionContext.completeRegistrationRequest(using: credential, completionHandler: nil)
                        }
                    }
                }
            }, detail: detail)
        } catch { cancel(.failed) }
    }
}
