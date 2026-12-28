# ZeroVault 功能与界面审核

[运行回归](implementation-roadmap.md#自动化验证) · [签名联调](developer-assets.md#本机签名联调) · [真机待办](implementation-roadmap.md#待验收)

## 按用户任务审视功能

本轮以 Mac 三个工作区为主，同时检查共用表单、iOS 列表和工具调用。下表记录产品取舍与验证重点。标有「改」的流程有实现变更，其余保留现有交互。下方用例表列出各分支的自动化或人工验收入口。

| 功能 | 产品取舍 | 用户操作与恢复 | 界面反馈 | 代码核对重点 |
| --- | --- | --- | --- | --- |
| 建箱与改名 · 改 | 名称便于识别，ID 标识保险箱 | 输入时纠错，允许仅修改自身名称的大小写 | 去掉「创建后无法更改」，在字段旁说明限制 | [名称校验][testVaultNameFeedbackUsesCanonicalNamesAndChecksCopySourceFirst]复用核心规则，改名排除自身 ID |
| 解锁、改密与本机验证 · 改 | 保留主密码入口 | Mac 解锁失败后可直接重新输入，改密成功后重新解锁 | 锁定页保留目标箱名和失败原因 | 切箱后旧请求失效，空闲到期清理会话 |
| 锁定、移除与全局服务 · 改 | 区分锁箱、本机移除与云端删除 | 移除前核对副本和未同步修订，保留取消 | 操作范围与风险同屏 | 点击时固定移除预览或改名内容，提交时核心再核对 |
| 搜索、标签、收藏、最近与已删除 · 改 | 在当前列表内缩小范围 | 零命中先清搜索，保留列表和已选筛选 | 侧栏长分类名换行，已删除提示按标题搜索，空页不重复输入内容 | 搜索与空页共用去首尾空白后的查询，最近使用保留浏览顺序 |
| 空箱、隐藏条目与历史损坏 · 改 | 不把不可读内容说成空箱 | 仅空箱引导首次添加，历史损坏提供独立恢复 | 格式不支持与损坏分别提示 | 区分不可用修订、已删除版本和历史验证失败 |
| 命令面板、菜单与键盘 · 改 | 保留常用动作的直接入口 | 结果移动后保持目标，消失后重新选择 | 零命中不重复查询内容，清除后聚焦输入框 | 快捷键执行前检查会话与稳定编号 |
| 登录、私密文本、笔记及编辑 · 改 | 保留按类型填写的表单 | 长表单可滚动，失败后保留草稿 | 恢复系统滚动指示，错误增加图标 | 保存前复核修订，提交后刷新失败则锁箱 |
| 冲突、删除与版本历史 | 保留分支，用户选择最终版本 | 可恢复旧版或保留删除 | 同名版本用时间和编号区分 | 匹配分支不丢失其他父修订 |
| 密码生成、安全检查 · 改 | 替换和外部查询须明确发起 | 可取消查询，保留离线入口 | 无可查密码时说明原因，区分本机文件和联网查询 | 修订变化后丢弃迟到结果 |
| 动态验证码、钱包与剪贴板 · 改 | 敏感内容短时可见 | 更换草稿先确认，切换条目收起预览 | 展示验证码周期和钱包地址验证状态 | Mac 切离条目时[清理该条目的复制内容][testLeavingCopiedItemEndsCountdownWithoutClearingUnrelatedWrites]，保留其他应用的新写入 |
| 通行密钥与系统填充 | 系统建议只引用有效条目 | 历史损坏暂停填充，修复后重建 | 标出需重新登记或不可用的设备能力 | 核对箱 ID、修订和设备绑定，需签名真机验收 |
| 备份、合并与独立副本 · 改 | 合并保留历史，副本独立命名 | 验档后选路径，名称冲突可原地修改 | 优先说明副本与来源同名 | 核心提交前重算预览，失败回滚 |
| 云端导入 · 改 | 同名远端箱允许本机别名 | 区分名称无效和本机重名，换号后重查 | 名称提示与建箱一致，同名时显示 ID | 验证通过才使用本机名，忽略过期查询 |
| 个人同步、迁移与云端删除 | 每箱只使用一个后端 | 暂停、重试和删除按目标箱执行 | 分开显示账号状态、逐箱进度及冲突 | 中断后核对修订与远端状态，双机验证另列 |
| 只读共享 | 分开管理发布者和查看者 | 发布、设备批准与撤权保留独立确认 | 明示待发布、离线和重试状态 | 远端回读后提交，切箱废弃旧操作 |
| SSH 导入、签名和 Git | 选钥与签名分开授权 | 文件导入可取消，每次签名核对目标 | 显示身份、公钥指纹和调用来源 | 签名前后复核会话与修订，专用 OpenSSH 联调另验 |
| 环境变量集、项目声明和 CLI · 改 | 只交付获批范围 | 放宽限制先确认，明确环境继承方式 | 格式有误或重名时在输入处提示，改正后恢复保存 | [草稿校验][testEnvironmentInputRejectsMalformedDraftAndClearsWarningOnCorrection]复用核心解析规则，交付前重查项目和条目 |
| 审批队列和接入设置 · 改 | 区分本箱权限和全局暂停 | 允许拒绝或超时，批准不绑定默认回车 | 按目标箱分组，显示申请范围和倒计时，接入按钮保留完整标题 | 决定绑定原请求，断开后取消旧操作 |
| MCP 配对、权限与撤销 · 改 | 已配对和可执行命令是两种状态 | 读取失败可重试，保留已核实的在线连接 | 不再把配对读取失败显示为无连接，在线无授权时给出说明 | [读取与恢复][testAccessExpirySurvivesUnreadableRulesAndClockRollback]分别核对在线连接和已保存配对 |
| MCP 组合执行与输出 | 默认只返回退出状态 | 获取脱敏输出需单次批准，取消后可重试 | 审批中区分输出模式和密钥用途 | 复核所有关联修订，撤权后丢弃迟到结果 |
| 活动筛选与返回 · 改 | 保留关联对象与全箱两种视角 | 零命中可只重置来源和结果，清除全部仍在顶部 | 明确两个动作的范围 | [局部重置][testResetLogFiltersKeepsLinkedActivityAndTimelinePreference]保留关联编号和时间线偏好 |
| 时间线、审计与权限追溯 | 区分批准、执行和最终结果 | 从记录查看有效权限，修复损坏日志后重新读取 | 分来源报告错误，记录失效后隐藏操作 | 按来源和事件编号定位，历史记录不授予权限 |

## Mac 窗口实测

2026-12-28 在 macOS 27.3.1 上运行独立的未签名 Debug 应用。用 `--library-sample` 启动临时保险箱。以下操作使用 mock 数据，实际运行 Mac 窗口、文件对话框和本地保险库。

- 逐类打开九类条目，用[键盘遍历用例][testMockLibraryWindowVisitsEveryEntryKind]核对每行选中状态。检查[实体密钥恢复入口][testHardwareRecoveryActionRequiresAtLeastOneSavedValue]、长标题、标签、收藏、最近、命令面板和已删除搜索。
- 新建、显示、复制、隐藏、删除并恢复私密文本。生成密码，修复弱密码后再从历史恢复。复制动态验证码、环境变量名和项目声明。复测重名变量改正后保存、锁定后输错密码再用键盘解锁。
- 将 29 条记录导出为加密备份，通过系统文件选择器重新打开，验证同名限制后恢复为独立副本。解锁副本核对 29 条记录，抽查恢复条目的收藏和标签。另建空箱检查首次添加和安全检查空状态。
- 查看条目权限、筛选活动、切换 SSH、CLI 和 MCP 接入说明。云同步、只读共享、系统填充和本机验证仅检查入口与可用状态。本轮未启动代理、连接云账号、发起联网密码查询或执行系统认证。

## 入口与验证

测试使用临时保险箱和 mock 数据。下表链接到用例或验收步骤。构建通过后，仍需单独核对系统认证、云端服务和真机交互。

### Vault · 保险箱

| 流程 | 本机回归重点 |
| --- | --- |
| [建箱与解锁](../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift) | 损坏文件不阻塞健康箱。重开表单后旧请求不能建箱。切箱中断设备认证，可立即解锁新箱。切回时旧按钮失效。 |
| [主密码与设备认证](../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift) | [口令确认和解锁][testPasswordConfirmationUsesTheSameBytesAsUnlock]按相同字节校验。改密即锁箱，迟到的[设备认证](../Core/Tests/VaultCoreTests/LocalUnlockTests.swift)不能恢复授权。[锁屏、休眠和切换用户](../macOS/Tests/WorkspaceTests/WorkspaceFixture.swift)撤销会话并清理剪贴板。 |
| [条目筛选][testLibraryGroupsHardwareAndSoftwareKeysAndOmitsDeletedItems] | 硬件 SSH、软件 SSH 和开发凭据分组与菜单选项一致。[最近使用][testRecentNavigationKeepsRowsStableUntilReopening]在连续移动选择时保持行序，重新进入才重排。[Mac 窗口测试][testRecentWindowKeyboardNavigation]核对方向键、搜索回车焦点、锁箱重开后的选中行和详情。 |
| [命令面板][testPaletteWindowRoutesKeysAfterResultChanges] | [中英文工作区搜索][testPalettePrioritizesWorkspaceNamesInBothLanguages]优先匹配名称，回车进入对应工作区。插入条目时保留选择。选中项消失后，即使重新出现也须重新选择。[锁箱或切换会话][testPaletteChoiceExpiresOnDeletionLockAndSessionReplacement]后旧操作失效。 |
| [条目与历史](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 搜索命中冲突分支时需选定版本才能复制。[编辑、收藏和删除][testEntryActionsExpireAfterRelockOrRevisionChangeAndFreshDeletionWorks]核对会话与分支。写入失败保留草稿，写入后刷新失败则锁箱。[最新修订损坏或缺失][testDamagedOrMissingTipCannotExposeAnEarlierCredential]时隐藏整个条目。[离线清单校验失败][testOfflineInventoryRejectsLossDamageAndSubstitutionUntilRestored]时禁止写入，[恢复为独立副本][testUnverifiedInventoryKeepsSourceReadOnlyAndAllowsIndependentRecovery]保留原文件。核对[变量集历史][testEnvironmentHistoryReportsRestrictionsForEachRevision]和[保留删除][testKeepingDeletionRequiresTheSelectedCurrentConflictBranch]。 |
| 敏感详情 | [SSH 私钥复制][testSSHPrivateKeyCopyDropsBackgroundApprovalAndAllowsRetry]在后台丢弃迟到的认证结果，重试成功后锁箱清空隔离剪贴板。[窗口缩放][testDetailExpirySurvivesWindowResize]不延长预览。[切换条目或退到后台][testDetailAccessDropsLateVerificationAndAllowsFreshRetry]后丢弃迟到的授权。[密码与 Token][testCredentialRevealIsBoundToCurrentDetailAndExpires]只在当前详情显示，计时器延迟也不能延长 20 秒期限。 |
| [安全健康度](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 弱密码、复用、冲突和缺失记录分别提示。修订变更或锁箱后丢弃旧结果。[离线检查](../Core/Tests/VaultCoreTests/DeveloperTests.swift)拒绝被替换的文件，[网络检查](../Core/Tests/VaultCoreTests/BoundedHTTPClientTests.swift)限制重定向和响应大小。 |
| [MFA 与动态验证码](../Core/Tests/VaultCoreTests/DeveloperTests.swift) | 按域名和账号字节匹配。验证 SHA-1、SHA-256、SHA-512、无效密钥和周期边界。[菜单](../macOS/Tests/WorkspaceTests/MenuTests.swift)仅复制当前版本和周期的验证码。 |
| [钱包与剪贴板](../macOS/Tests/WorkspaceTests/LibraryTests.swift) | 三条链的[地址派生和内存检查](../Core/Sources/CWallet/UPSTREAM.md)、[跨箱与草稿替换](../Core/Tests/VaultCoreTests/WalletTests.swift)、读取失败重试。来源失效时清除[剪贴板](../macOS/Tests/WorkspaceTests/MenuTests.swift)，保留用户后来复制的内容。 |
| [填充暂停][testUnverifiedHistorySuspendsOnlyItsProviderAndRecoversPendingRegistration] | 本机历史损坏后拒绝旧选择，[暂停前发起的签名][testSuspendingProviderDuringSigningDiscardsTheResult]不交付。修复后导入待处理记录，保留手动撤权。 |
| [同名箱替换][testSameNameCloudReplacementRetiresDetachedSessionAndWorkspace] | 原文件仍在时拒绝覆盖。移走原文件后，导入成功才撤销旧会话、清空详情并更新目录。[备份恢复][testSameNameBackupReplacementReopensOnlyRestoredContents]后重新解锁只显示新箱内容。 |
| [同源重建][testRebuildingVaultRetiresLocalAccessAndPreservesPendingPasskey] | 从备份或云端重建后，[清除旧工作区][testCloudRebuildClearsOnlyTheReplacedWorkspace]，撤销填充授权并保留待导入记录。[密钥不匹配][testRestoreWithDifferentVaultKeyCannotRemoveProviderJournal]时保留原索引。 |
| [系统填充](../Core/Tests/VaultCoreTests/ProviderTests.swift) | [单箱损坏][testUnreadableBoxIsIsolatedDuringDiscoveryButBlocksExclusionChecks]不影响其他箱，查重失败时拒绝注册。[签名前核对凭据][testPasskeyIndexMustIdentifyTheSealedCredentialBeforeSigning]。撤权后清除迟到的建议，[选择窗口](../macOS/Tests/WorkspaceTests/ProviderPickerTests.swift)关闭后旧按钮失效。 |
| [菜单与语言](../macOS/Tests/WorkspaceTests/MenuTests.swift) | 系统语言优先级、中英文切换、单复数、外观、授权理由和过期菜单。[构建产物检查](../scripts/test-localization.swift)核对主应用与扩展的倒计时和填充提示。 |

### 备份、同步与恢复

| 流程 | 本机回归重点 |
| --- | --- |
| [备份与恢复](../macOS/Tests/WorkspaceTests/BackupExportTests.swift) | 拒绝空文件和超过 64 MiB 的备份。导出取消后可立即重试。[关闭旧表单][testLateDismissalCannotCancelNewRestoreOrItsTemporaryUnlock]或[取消选择][testCancelledBackupSelectionKeepsCurrentTemporaryUnlock]不影响当前预览和临时解锁。 |
| 合并 | [提交前取消][testCancelledMergePreservesTargetPreviewAndCanRetry]和[首条写入后取消][testCancellationAfterFirstMergeWriteRollsBackSQLiteAndRetries]均可重试。[同编号修订不一致][testFreshExportAuthorizationAndConflictingArchiveCannotOverwriteLocalData]时保留原件。 |
| [合并时进程退出](../Core/Tests/VaultCoreTests/BackupInterruptionTests.swift) | 子进程写入首条修订后退出。重开核对回滚日志恢复、原数据和备份字节，再用同一备份重试。 |
| 存储空间不足 | [限制 SQLite 页数][testFullDatabaseRollsBackMergeAndPreservesPreviousSnapshot]验证失败回滚和重试。[导出失败][testStorageFullUsesAppLanguageAndDiscardsFailedExport]核对中英文提示和面板清理。 |
| [云端导入][testSameNameCloudVaultsRequireIDAndImportOnlyTheSelectedHistory] | [同名箱和相同 ID 前缀][testCloudImportDistinguishesSameNameAndPrefixInBothLanguages]按完整 ID 区分。取消或换号后[忽略迟到的下载并允许重试][testImportRejectsLateRevisionAfterCancelOrAccountChangeAndCanRetry]。 |
| [多设备改密][testConcurrentPasswordHeadsRequireChoiceAndMergeOnResolve] | 排除未改密分支。云端有多个候选时禁止按顺序选密码，冲突变化后拒绝旧确认。[按名称或 ID 导入][testImportKeepsConcurrentDrivePasswordsUntilExplicitResolution]保留冲突，解决后两端用选定密码重新解锁。 |
| [个人同步](cloud-sync.md) | [同名异箱][testStaleBoxCannotReadOrPauseSameNameSync]不能读取或暂停对方的同步。[本机历史不完整][testIncompleteLocalHistoryCannotReachBackend]时零上传。[CloudKit 逆序回调][testCloudKitBatchesRespectHistoryDespiteReorderedCallbacks]仍按父修订优先组批。临时故障可[自动重试][testAutomaticSyncOnlyRetriesTransientFailures]，冲突、授权、配额和数据错误需处理。 |
| 删除云端副本 | [确认页][testCloudCopyRemovalCanStartEnabledAndBindsReviewToSession]绑定当前箱与会话。[删除中断][testInterruptedCloudDeleteReconcilesWithoutDeletingNewFiles]后只读核对，不扩大删除范围。[重启后停止部分删除][testMigrationRecoveryPartialDeletionAfterRestart]须重新核实副本。[换号][testAccountChangeDuringDeletionLeavesRemovalPending]保留进度。[本机缺失已确认修订][testConfirmedTipLossSurvivesPauseAndCannotBeForgottenByRemovingOrChangingBackend]时保留进度。[重新开启][testReenableAfterCloudRemovalPreservesAuthenticatedUnavailableItems]保留原始密文。 |
| 同步迁移 | [竞争停写][testDriveFollowerAcceptsCompetingFreezeDecision]按最终决定恢复。[在途改名][testMigrationRecoveryInFlightRename]重启后可继续或撤销。[撤销后改密重试][testMigrationRecoveryRetryAfterRotation]验证新设备下载。 |
| [设备绑定条目](../Core/Tests/VaultCoreTests/DeviceBoundStorageTests.swift) | [隐藏条目][testHiddenHistoryCanResumeAcrossSyncAndBackupMerge]支持分批同步和备份合并。[首次导入][testFirstImportRejectsKeyReplacementWithinOneBatch]和[历史恢复][testPrivateKeysAreImmutableAcrossEditsDeletionHistoryAndReplay]都拒绝替换私钥。 |
| [Mac 共享箱](shared-vault/README.md) | 创建、加入、批准与移出设备、笔记发布、缓存重验和停止分享。回执丢失后可重试。切箱后旧批准与发布操作失效，自动刷新不延长空闲期限。 |

### Access · 访问管理

| 流程 | 本机回归重点 |
| --- | --- |
| [审批预览][testApprovalPreviewsEscapeFormattingWithoutChangingDeliveryOrAudit] | [解锁前][testInvalidScopeNamesCannotPromptForUnlock]拒绝无效名称。预览标明方向控制符，交付保留原参数，审计不含完整参数和正文。 |
| [接入设置][testConnectionSetupSectionsWithLocalAgentOnAndOff] | 中英文分别渲染 SSH、CLI 和 MCP 页面。打开设置不启动代理、不更改密钥文件或已知主机。 |
| [审批窗口](../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift) | [解锁提示][testUnlockExplainsWhatTheRequestCanDoBeforeFurtherApproval]说明解锁后可访问的内容和仍需批准的操作。回车不默认批准，Esc 可拒绝。并发申请分别倒计时，重试按请求编号区分。其他窗口解锁后清除密码草稿。mock 开盖后恢复快捷按钮，仍需明确批准。 |
| [SSH](developer-assets.md#本机活动记录损坏时) | [代理诊断][TestDoctorProjectAndGitSigningPrivacy]覆盖多代理、套接字误配和配置隐私。验证 OpenSSH 互通、锁箱审批和超时。[重开历史][testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes]核对用途与结果，损坏时拒签。 |
| SSH 文件导入 | 使用[配套的 OpenSSH 文件][testSSHFileImportReadsMatchingOpenSSHFiles]核对私钥、公钥和证书。[同路径重试、重新打开表单或锁箱][testSSHFileImportRejectsLateResultsAfterRetryReopenAndLock]后忽略旧请求的结果。 |
| SSH 身份 | [标题与证书标记][testSSHApprovalTitleAndCertificatePrivacy]遵循锁箱限制。[系统签名程序][testSystemSSHKeygenSignsAndVerifiesThroughBothAgents]经两类代理签名和验签。[ECDSA 公钥][testGitSigningAcceptsECDSAKeysWithoutCopyingComments]生成 Git 配置时移除注释。[损坏条目][testAgentStartsWithDamagedKeyAndRefreshesAfterRemoval]不阻塞代理启动和其他选钥文件。[CLI 与 MCP][testSSHCapabilitiesAndScopeAgreeOnInvalidAndRepeatedPublicKeys]排除无法唯一匹配的公钥。[认证中新增相同公钥][testAgentIsolatesInvalidKeysAndRefusesDuplicateDuringAuthentication]时不交付签名，清除重复后可重试。 |
| 限钥连接 | [只列批准的公钥][testAgentScopeFiltersIdentitiesAndSignatures]，省略注释。改名、[重新导入或重新解锁][testSSHScopeCannotFollowReimportOrReunlock]后旧连接失效。修改其他密钥无影响，[签名期间撤销配对][testScopedSignatureRequiresLivePairAfterUnrelatedEdit]不交付结果。 |
| 私密文本与登录凭据 | [备份恢复][testCredentialBackupKeepsMultilineSecretAndPublishesOnlyLoginDomain]保留多行原文，自动填充只收录登录域名。[编辑器][testSecretEditorMasksSavedValuesAndHidesOnExit]在离开前台时隐藏内容。[搜索][testSecretContentStaysOutOfSearch]排除正文。 |
| [环境变量集](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | [编辑器](../macOS/Tests/WorkspaceTests/LibraryTests.swift)默认隐藏已有值。模板只展开一次，检查空引用和字节上限。失效的[详情与菜单](../macOS/Tests/WorkspaceTests/MenuTests.swift)不能复制旧值。 |
| [CLI](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | [参数错误](../CLI/main_test.go)不回显输入。[同名条目][testDuplicateDuringApprovalStopsDeliveryAndGrant]阻止交付。核对[空环境和管道](../CLI/p2_test.go)、[授权范围](../CLI/broker_pairing_test.go)、[分块脱敏][TestRedactorJSONVariantsAcrossEverySplit]与交付方式变更后重新审批。 |
| [GitHub CLI](developer-assets.md#用-zv-gh-运行-github-cli) | 使用 mock broker 和 mock 凭证，真实启动 mock `gh` 脚本，核对[单变量映射与继承清理][TestGHSingleTokenEnvironment]、[限钥代理和 Git 签名配置][TestGHSSHLinkage]、[双路输出脱敏与退出码][TestGHTTYRedaction]。有控制终端时检查[子进程的终端和管道][TestGHOutputDescriptors]。申请前[拦截打印 Token 的命令][TestGHRefusesTokenOutputBeforeBroker]，审批后[复核声明与命令文件][TestGHRechecksProjectAndExecutable]。 |
| 项目声明和环境模式 | `zv init --check` 核对[变量映射和 MCP 声明][TestInitCheckCredentialAndMapReferences]，与 `zv gh` 使用相同的[变量集回退顺序][TestInitCheckGitHubUsesWrapperSetFallback]。从条目[只复制名称并复核修订][testCLIProjectCopiesOnlyNamesAndRechecksHeads]，[拒绝空变量集并省略私钥][testCLIProjectRejectsMissingVariablesAndOmitsPrivateKey]。真实运行 CLI 子进程，核对[继承启动环境及同名覆盖][TestRunEnvironmentMatchesApprovedDelivery]、[精简环境][TestBuildEnvCleanKeepsOnlyBaseAndAuthorized]与审批内容一致。 |
| 访问管理卡片 | [窄窗口撤销单条授权][testNarrowAccessRevokesOnlyTargetMCPCommandAndKeepsBothConnections]保留两条连接。[并发审批][testConcurrentSSHRequestsReuseInboxAndClearOnDisconnectAndSwitch]核对焦点和清理。[断开确认框][testConnectionRevokeButtonPresentsConfirmation]取消时保留同项目的两条连接，确认后只断开目标连接。[过期的批量确认][testBulkRevocationRejectsStaleScope]不能撤销替换后的对象。[单条撤销][testMCPCommandRevocationShowsScopeWithoutDisconnect]显示命令、参数匹配限制和环境模式，提示撤销后保留 MCP 连接。 |
| [MCP 工具清单][TestMCPHandshakeAndToolsExposeNoSecretGetter] | 仅开放 `list_credentials` 和 `run`。[旧工具][TestRetiredMCPToolsNeverReachBroker]在调用本机服务前拒绝，不允许直接读取凭证。只列出[项目已声明的名称与类型][TestMCPListCredentialsReturnsOnlyDeclaredNames]，核对[环境模式与配对范围][testMCPCatalogLimitsNamesAndBindsEnvironment]，阻止[配对期间扩大范围][TestMCPCredentialScopeCannotExpandDuringPairing]。 |
| 交付边界 | [取消执行后重试][TestMCPStdioCancelExecutionAndRetry]核对 stdio 响应。[声明解析][TestMCPCredentialsRequireExplicitVariableNames]与[复制项目配置][testMCPCommandEnvironmentBoundary]均拒绝保留变量。[修订复核时取消][testCancellationDuringRevisionCheckPreventsDelivery]不交付，[半帧断开][TestRunnerRejectsInterruptedDelivery]不返回结果。 |
| 组合授权撤销 | [复用匹配][testMCPCommandBindingIncludesScopeAndByteExactArguments]按完整参数、项目和修订验证。[签名中撤销组合授权][testMCPCommandGrantRevokedDuringScopedSignatureDoesNotReleaseIt]保留配对，丢弃签名结果。 |
| MCP 命令审批 | [一次批准只用于本次申请][testMCPCommandSingleUseRequiresFreshApprovalAndAuditsOnlyNames]。[精确匹配、到期与撤销][testMCPCommandGrantMatchesExactRequestExpiresAndRevokesInFlight]覆盖会话授权。[审批中取消][testMCPCommandCancellationDuringApprovalKeepsPairButRequiresRetry]保留连接，重试须重新申请。[SSH 密钥重名][testDuplicateKeyDuringMCPApprovalCannotIssueScope]时中止选钥。 |
| 组合调用 | [多个环境变量集与限钥 Git][TestMCPCombinedCredentialPlanAndScopedGit]一起交付。拒绝[无效组合][testMCPCommandInvalidCombinationNeverRequestsApproval]。审批前后[逐项复核修订及密钥][testMCPCommandRechecksEverySetAndSelectedKeyBeforeAndAfterApproval]，启动前[复核执行目标和项目范围][TestRunnerRechecksScopeBeforeStart]。 |
| 执行进程与结果 | [签名执行进程联调](../scripts/test-signed-runner.py)使用 mock 项目和凭证，真实运行签名测试宿主、桥接进程和同包执行进程。测试[分帧和回执通道][testOneShotDeliveryAndBoundedStatus]、[无效帧][testRefusesTruncatedOrOversizedFrame]、[背压中取消和断连][testCancelDuringBackpressureAndPeerExit]及[执行中撤销][testRevocationClosesInputDuringExecution]。未取得[最终确认][TestRunnerNeedsFinalHostConfirmation]时不向客户端交付结果。 |
| MCP 输出模式 | 默认[仅返回退出状态][TestRunnerIsolatesStatusAndChildEnvironment]。返回脱敏输出须[单次明确批准][testMCPCommandOutputRequiresOneTimeConsentAndNeverEntersAudit]，验证[先脱敏后截断][TestRunnerRedactsBeforeOutputLimit]、[无效文本隐藏双路输出][TestRunnerHidesBothStreamsOnInvalidText]和[拒绝混合输出模式][TestCommandResultRejectsMixedOutputModes]。 |
| [MCP 请求与取消](../CLI/mcp_stream_test.go) | 拒绝重复字段和[含 null 的 SSH 参数][TestMCPRejectsInvalidSSHArguments]。取消按请求编号匹配。[立即重试][TestMCPImmediateRetryWhileCancelledPairingDrains]可以重新配对，旧队列和重复取消不会多弹窗。撤权后丢弃迟到结果。[主命令退出][TestScopedCommandCannotLeaveBackgroundWorkAfterExit]清理同组任务，[桥接终止][TestMCPTerminationStopsChildAndBacklog]清空队列。 |

### Activity · 活动记录

| 流程 | 本机回归重点 |
| --- | --- |
| [关联活动][testActivityScopesUseStableIdentityAndIntersectWithFilters] | 条目、授权与连接按编号筛选。[相同密钥与报文][testScopedSSHActivityLinksOnlyItsOwnSigningAttempts]按选钥申请区分签名。[逐层返回][testNestedActivityLinksRestoreEachScopeWithoutReplayingDecisions]恢复筛选和选择，[侧栏切换][testSidebarLeavesLinkedPagesAndKeepsMainActivitySelection]回到全箱列表。 |
| 日志表格和时间线 | [逐层返回][testAccessReturnRestoresOnlyTheOriginatingCardAndDetails]恢复原卡和详情。按[申请时间排序][testActivityRequestOrderIsIndependentOfCompletionTime]。[窄窗口][testActivityTableHidesOnlyTheReferenceAtNarrowWidth]保留时间、来源、操作和结果。[刷新][testActivityRefreshDoesNotTransferSelectionToAnotherSourceOrRow]不误选其他记录，返回后[恢复屏幕外的选择项][testReturnToActivityRestoresAnOffscreenSelection]。[锁箱清空][testActivityWorkspaceRendersAndClearsOnLock]。 |
| 审批与执行结果 | [批准后中断][testBlockedAfterApprovalIsNotPresentedAsUserDenial]保留审批决定。[MCP 命令][testMCPCommandSeparatesApprovalFromDeliveryAndExit]区分批准、交付与退出。[审计失败][testMCPCommandAuditFailureBlocksPermitAndFinalReply]阻止交付或返回结果，[断开连接或结束会话][testMCPCommandLateSuccessRejectedAfterConnectionOrSessionEnds]后丢弃迟到结果。 |
| [权限追溯][testActivityShortcutOpensOnlyTheMostSpecificCurrentAccess] | 从申请打开匹配的授权。取消撤销后返回原行，确认撤销后旧入口失效。历史损坏分别提示修复。 |
| 审计保留范围 | [SSH][testSSHHistoryRetainsLatestCompletedRequestsOnceEach] 超限后每个请求只留一个最终结果。[CLI 与 MCP][testRuleCanBeTracedAndRevokedAfterOriginalApprovalLeavesAudit] 共用上限。长期规则原申请移出后，复用仍关联原编号，撤销后重新审批。 |
| [权限到期与恢复](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | 申请写入失败时不弹窗。重开不重放，切换会话取消在途请求。[长期规则不可读][testUnreadableRulesPreserveRevocationButCannotAuthorizeDelivery]时仍可撤销会话授权。断连后隐藏旧授权。 |

## 交付边界

[签名测试](../scripts/test-signing.py)用 mock 应用验证文件不可执行、CLI 被符号链接替换、多余扩展、AutoFill 声明缺失和权限越界。临时签名双架构 mock 程序，验证能识别仅一个架构使用开发云环境的错误。正式签名与公证仍按[分发验收](release/README.md)单独检查。

macOS 全量 XCTest 偶发 `contactsd.persistence` 连接报错。已在 Core 和工作区确认测试发现阶段的 `_allSubclasses` 枚举会触发 `ContactsUICore` 初始化。单跑对应测试类可对照排查。应用运行时或其他数据库的错误需单独定位。

真实邀请投递、服务器撤权和系统认证仍需[签名设备验证](shared-vault/README.md#mac-真机验收)。[MCP 命令](developer-assets.md#mcp-服务)可使用继承的环境变量及获批的保险箱变量。输出脱敏无法保证识别所有继承的秘密，撤销授权也无法收回已交付的值。第三方密码库仅做集成与互通验证，未进行独立密码学审计。

<!-- Generated by scripts/check-audit.py --write -->

[TestBuildEnvCleanKeepsOnlyBaseAndAuthorized]: ../CLI/main_test.go#L244
[TestCommandResultRejectsMixedOutputModes]: ../CLI/runner_test.go#L265
[TestDoctorProjectAndGitSigningPrivacy]: ../CLI/ssh_test.go#L338
[TestGHOutputDescriptors]: ../CLI/gh_test.go#L287
[TestGHRechecksProjectAndExecutable]: ../CLI/gh_test.go#L246
[TestGHRefusesTokenOutputBeforeBroker]: ../CLI/gh_test.go#L77
[TestGHSSHLinkage]: ../CLI/gh_test.go#L168
[TestGHSingleTokenEnvironment]: ../CLI/gh_test.go#L110
[TestGHTTYRedaction]: ../CLI/gh_test.go#L209
[TestInitCheckCredentialAndMapReferences]: ../CLI/init_test.go#L260
[TestInitCheckGitHubUsesWrapperSetFallback]: ../CLI/init_test.go#L289
[TestMCPCombinedCredentialPlanAndScopedGit]: ../CLI/runner_test.go#L184
[TestMCPCredentialScopeCannotExpandDuringPairing]: ../CLI/project_test.go#L554
[TestMCPCredentialsRequireExplicitVariableNames]: ../CLI/project_test.go#L538
[TestMCPHandshakeAndToolsExposeNoSecretGetter]: ../CLI/p2_test.go#L241
[TestMCPImmediateRetryWhileCancelledPairingDrains]: ../CLI/mcp_stream_test.go#L244
[TestMCPListCredentialsReturnsOnlyDeclaredNames]: ../CLI/p2_test.go#L281
[TestMCPRejectsInvalidSSHArguments]: ../CLI/p2_test.go#L316
[TestMCPStdioCancelExecutionAndRetry]: ../CLI/mcp_stream_test.go#L647
[TestMCPTerminationStopsChildAndBacklog]: ../CLI/mcp_stream_test.go#L515
[TestRedactorJSONVariantsAcrossEverySplit]: ../CLI/main_test.go#L150
[TestRetiredMCPToolsNeverReachBroker]: ../CLI/p2_test.go#L618
[TestRunEnvironmentMatchesApprovedDelivery]: ../CLI/main_test.go#L363
[TestRunnerHidesBothStreamsOnInvalidText]: ../CLI/runner_test.go#L256
[TestRunnerIsolatesStatusAndChildEnvironment]: ../CLI/runner_test.go#L86
[TestRunnerNeedsFinalHostConfirmation]: ../CLI/runner_test.go#L280
[TestRunnerRechecksScopeBeforeStart]: ../CLI/runner_test.go#L106
[TestRunnerRedactsBeforeOutputLimit]: ../CLI/runner_test.go#L237
[TestRunnerRejectsInterruptedDelivery]: ../CLI/runner_test.go#L298
[TestScopedCommandCannotLeaveBackgroundWorkAfterExit]: ../CLI/p2_test.go#L581
[testAccessExpirySurvivesUnreadableRulesAndClockRollback]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1196
[testAccessReturnRestoresOnlyTheOriginatingCardAndDetails]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L354
[testAccountChangeDuringDeletionLeavesRemovalPending]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L1672
[testActivityRefreshDoesNotTransferSelectionToAnotherSourceOrRow]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L744
[testActivityRequestOrderIsIndependentOfCompletionTime]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L733
[testActivityScopesUseStableIdentityAndIntersectWithFilters]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L303
[testActivityShortcutOpensOnlyTheMostSpecificCurrentAccess]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L668
[testActivityTableHidesOnlyTheReferenceAtNarrowWidth]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L759
[testActivityWorkspaceRendersAndClearsOnLock]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L826
[testAgentIsolatesInvalidKeysAndRefusesDuplicateDuringAuthentication]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L1204
[testAgentScopeFiltersIdentitiesAndSignatures]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1531
[testAgentStartsWithDamagedKeyAndRefreshesAfterRemoval]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2931
[testApprovalPreviewsEscapeFormattingWithoutChangingDeliveryOrAudit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1504
[testAutomaticSyncOnlyRetriesTransientFailures]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2960
[testBlockedAfterApprovalIsNotPresentedAsUserDenial]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L469
[testBulkRevocationRejectsStaleScope]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1100
[testCLIProjectCopiesOnlyNamesAndRechecksHeads]: ../macOS/Tests/WorkspaceTests/MenuTests.swift#L692
[testCLIProjectRejectsMissingVariablesAndOmitsPrivateKey]: ../macOS/Tests/WorkspaceTests/MenuTests.swift#L718
[testCancelDuringBackpressureAndPeerExit]: ../Core/Tests/VaultCoreTests/SignedCommandRunnerTests.swift#L86
[testCancellationAfterFirstMergeWriteRollsBackSQLiteAndRetries]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L840
[testCancellationDuringRevisionCheckPreventsDelivery]: ../Core/Tests/VaultCoreTests/SignedCommandRunnerTests.swift#L71
[testCancelledBackupSelectionKeepsCurrentTemporaryUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L873
[testCancelledMergePreservesTargetPreviewAndCanRetry]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L809
[testCloudCopyRemovalCanStartEnabledAndBindsReviewToSession]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L611
[testCloudImportDistinguishesSameNameAndPrefixInBothLanguages]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L582
[testCloudKitBatchesRespectHistoryDespiteReorderedCallbacks]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L945
[testCloudRebuildClearsOnlyTheReplacedWorkspace]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L793
[testConcurrentPasswordHeadsRequireChoiceAndMergeOnResolve]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L737
[testConcurrentSSHRequestsReuseInboxAndClearOnDisconnectAndSwitch]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2435
[testConfirmedTipLossSurvivesPauseAndCannotBeForgottenByRemovingOrChangingBackend]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L277
[testConnectionRevokeButtonPresentsConfirmation]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1128
[testConnectionSetupSectionsWithLocalAgentOnAndOff]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1133
[testCredentialBackupKeepsMultilineSecretAndPublishesOnlyLoginDomain]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L85
[testCredentialRevealIsBoundToCurrentDetailAndExpires]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2006
[testDamagedOrMissingTipCannotExposeAnEarlierCredential]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L304
[testDetailAccessDropsLateVerificationAndAllowsFreshRetry]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1962
[testDetailExpirySurvivesWindowResize]: ../macOS/Tests/WorkspaceTests/SensitiveDetailTests.swift#L91
[testDriveFollowerAcceptsCompetingFreezeDecision]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L1117
[testDuplicateDuringApprovalStopsDeliveryAndGrant]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1766
[testDuplicateKeyDuringMCPApprovalCannotIssueScope]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1805
[testEntryActionsExpireAfterRelockOrRevisionChangeAndFreshDeletionWorks]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1893
[testEnvironmentHistoryReportsRestrictionsForEachRevision]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L606
[testEnvironmentInputRejectsMalformedDraftAndClearsWarningOnCorrection]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L358
[testFirstImportRejectsKeyReplacementWithinOneBatch]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L422
[testFreshExportAuthorizationAndConflictingArchiveCannotOverwriteLocalData]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L499
[testFullDatabaseRollsBackMergeAndPreservesPreviousSnapshot]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L901
[testGitSigningAcceptsECDSAKeysWithoutCopyingComments]: ../macOS/Tests/WorkspaceTests/SSHAgentSetupTests.swift#L43
[testHardwareRecoveryActionRequiresAtLeastOneSavedValue]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L1112
[testHiddenHistoryCanResumeAcrossSyncAndBackupMerge]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L387
[testImportKeepsConcurrentDrivePasswordsUntilExplicitResolution]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L448
[testImportRejectsLateRevisionAfterCancelOrAccountChangeAndCanRetry]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L1552
[testIncompleteLocalHistoryCannotReachBackend]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L209
[testInterruptedCloudDeleteReconcilesWithoutDeletingNewFiles]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L730
[testInvalidScopeNamesCannotPromptForUnlock]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1746
[testKeepingDeletionRequiresTheSelectedCurrentConflictBranch]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L572
[testLateDismissalCannotCancelNewRestoreOrItsTemporaryUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L651
[testLeavingCopiedItemEndsCountdownWithoutClearingUnrelatedWrites]: ../macOS/Tests/WorkspaceTests/MenuTests.swift#L170
[testLibraryGroupsHardwareAndSoftwareKeysAndOmitsDeletedItems]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L103
[testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L839
[testMCPCatalogLimitsNamesAndBindsEnvironment]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L984
[testMCPCommandAuditFailureBlocksPermitAndFinalReply]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1960
[testMCPCommandBindingIncludesScopeAndByteExactArguments]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2171
[testMCPCommandCancellationDuringApprovalKeepsPairButRequiresRetry]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1986
[testMCPCommandEnvironmentBoundary]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2296
[testMCPCommandGrantMatchesExactRequestExpiresAndRevokesInFlight]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2100
[testMCPCommandGrantRevokedDuringScopedSignatureDoesNotReleaseIt]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2266
[testMCPCommandInvalidCombinationNeverRequestsApproval]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2079
[testMCPCommandLateSuccessRejectedAfterConnectionOrSessionEnds]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2001
[testMCPCommandOutputRequiresOneTimeConsentAndNeverEntersAudit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2143
[testMCPCommandRechecksEverySetAndSelectedKeyBeforeAndAfterApproval]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2029
[testMCPCommandRevocationShowsScopeWithoutDisconnect]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1080
[testMCPCommandSeparatesApprovalFromDeliveryAndExit]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L224
[testMCPCommandSingleUseRequiresFreshApprovalAndAuditsOnlyNames]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1925
[testMigrationRecoveryInFlightRename]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L913
[testMigrationRecoveryPartialDeletionAfterRestart]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L970
[testMigrationRecoveryRetryAfterRotation]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L944
[testMockLibraryWindowVisitsEveryEntryKind]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L1125
[testNarrowAccessRevokesOnlyTargetMCPCommandAndKeepsBothConnections]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2371
[testNestedActivityLinksRestoreEachScopeWithoutReplayingDecisions]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L327
[testOfflineInventoryRejectsLossDamageAndSubstitutionUntilRestored]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L334
[testOneShotDeliveryAndBoundedStatus]: ../Core/Tests/VaultCoreTests/SignedCommandRunnerTests.swift#L23
[testPaletteChoiceExpiresOnDeletionLockAndSessionReplacement]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L121
[testPalettePrioritizesWorkspaceNamesInBothLanguages]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L701
[testPaletteWindowRoutesKeysAfterResultChanges]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L716
[testPasskeyIndexMustIdentifyTheSealedCredentialBeforeSigning]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L601
[testPasswordConfirmationUsesTheSameBytesAsUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L420
[testPrivateKeysAreImmutableAcrossEditsDeletionHistoryAndReplay]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L178
[testRebuildingVaultRetiresLocalAccessAndPreservesPendingPasskey]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L738
[testRecentNavigationKeepsRowsStableUntilReopening]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L256
[testRecentWindowKeyboardNavigation]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L142
[testReenableAfterCloudRemovalPreservesAuthenticatedUnavailableItems]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L351
[testRefusesTruncatedOrOversizedFrame]: ../Core/Tests/VaultCoreTests/SignedCommandRunnerTests.swift#L43
[testResetLogFiltersKeepsLinkedActivityAndTimelinePreference]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1616
[testRestoreWithDifferentVaultKeyCannotRemoveProviderJournal]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L796
[testReturnToActivityRestoresAnOffscreenSelection]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L778
[testRevocationClosesInputDuringExecution]: ../Core/Tests/VaultCoreTests/SignedCommandRunnerTests.swift#L57
[testRuleCanBeTracedAndRevokedAfterOriginalApprovalLeavesAudit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L923
[testSSHApprovalTitleAndCertificatePrivacy]: ../Core/Tests/VaultCoreTests/DeveloperTests.swift#L169
[testSSHCapabilitiesAndScopeAgreeOnInvalidAndRepeatedPublicKeys]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1827
[testSSHFileImportReadsMatchingOpenSSHFiles]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L1000
[testSSHFileImportRejectsLateResultsAfterRetryReopenAndLock]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2739
[testSSHHistoryRetainsLatestCompletedRequestsOnceEach]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L927
[testSSHPrivateKeyCopyDropsBackgroundApprovalAndAllowsRetry]: ../macOS/Tests/WorkspaceTests/SensitiveDetailTests.swift#L10
[testSSHScopeCannotFollowReimportOrReunlock]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1851
[testSameNameBackupReplacementReopensOnlyRestoredContents]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L812
[testSameNameCloudReplacementRetiresDetachedSessionAndWorkspace]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L855
[testSameNameCloudVaultsRequireIDAndImportOnlyTheSelectedHistory]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L1587
[testScopedSSHActivityLinksOnlyItsOwnSigningAttempts]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1435
[testScopedSignatureRequiresLivePairAfterUnrelatedEdit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1878
[testSecretContentStaysOutOfSearch]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L974
[testSecretEditorMasksSavedValuesAndHidesOnExit]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L390
[testSidebarLeavesLinkedPagesAndKeepsMainActivitySelection]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L377
[testStaleBoxCannotReadOrPauseSameNameSync]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L188
[testStorageFullUsesAppLanguageAndDiscardsFailedExport]: ../macOS/Tests/WorkspaceTests/BackupExportTests.swift#L61
[testSuspendingProviderDuringSigningDiscardsTheResult]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L333
[testSystemSSHKeygenSignsAndVerifiesThroughBothAgents]: ../Core/Tests/VaultCoreTests/DeveloperTests.swift#L575
[testUnlockExplainsWhatTheRequestCanDoBeforeFurtherApproval]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L145
[testUnreadableBoxIsIsolatedDuringDiscoveryButBlocksExclusionChecks]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L570
[testUnreadableRulesPreserveRevocationButCannotAuthorizeDelivery]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1161
[testUnverifiedHistorySuspendsOnlyItsProviderAndRecoversPendingRegistration]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L246
[testUnverifiedInventoryKeepsSourceReadOnlyAndAllowsIndependentRecovery]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L519
[testVaultNameFeedbackUsesCanonicalNamesAndChecksCopySourceFirst]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L1101
