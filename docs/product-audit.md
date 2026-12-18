# ZeroVault 功能与界面审核

[运行回归](implementation-roadmap.md#自动化验证) · [签名联调](developer-assets.md#本机签名联调) · [真机待办](implementation-roadmap.md#待验收)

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
| 敏感详情 | [切换条目或退到后台][testDetailAccessDropsLateVerificationAndAllowsFreshRetry]后丢弃迟到的授权。[密码与 Token][testCredentialRevealIsBoundToCurrentDetailAndExpires]只在当前详情显示，计时器延迟也不能延长 20 秒期限。 |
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
| 删除 iCloud 副本 | [确认页][testCloudCopyRemovalIsBoundToPausedVaultAndSession]绑定当前会话和已暂停的箱。密码错误、换号、锁箱和网络中断保留绑定。[本机缺失已确认修订][testConfirmedTipLossSurvivesPauseAndCannotBeForgottenByRemovingOrChangingBackend]时保留进度。[重新开启][testReenableAfterCloudRemovalPreservesAuthenticatedUnavailableItems]保留原始密文。 |
| [设备绑定条目](../Core/Tests/VaultCoreTests/DeviceBoundStorageTests.swift) | [隐藏条目][testHiddenHistoryCanResumeAcrossSyncAndBackupMerge]支持分批同步和备份合并。[首次导入][testFirstImportRejectsKeyReplacementWithinOneBatch]和[历史恢复][testPrivateKeysAreImmutableAcrossEditsDeletionHistoryAndReplay]都拒绝替换私钥。 |
| [Mac 共享箱](shared-vault/README.md) | 创建、加入、批准与移出设备、笔记发布、缓存重验和停止分享。回执丢失后可重试。切箱后旧批准与发布操作失效，自动刷新不延长空闲期限。 |

### Access · 访问管理

| 流程 | 本机回归重点 |
| --- | --- |
| [审批预览][testApprovalPreviewsEscapeFormattingWithoutChangingDeliveryOrAudit] | [解锁前][testInvalidScopeNamesCannotPromptForUnlock]拒绝无效名称。预览标明方向控制符，交付保留原参数，审计不含完整参数和正文。 |
| [接入设置][testConnectionSetupSectionsWithLocalAgentOnAndOff] | 中英文分别渲染 SSH、CLI 和 MCP 页面。打开设置不启动代理、不更改密钥文件或已知主机。 |
| [审批窗口](../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift) | [解锁提示][testUnlockExplainsWhatTheRequestCanDoBeforeFurtherApproval]说明解锁后可访问的内容和仍需批准的操作。回车不默认批准，Esc 可拒绝。并发申请分别倒计时，重试按请求编号区分。其他窗口解锁后清除密码草稿。mock 开盖后恢复快捷按钮，仍需明确批准。 |
| [SSH](developer-assets.md#本机活动记录损坏时) | [代理诊断](../CLI/ssh_test.go)覆盖多代理、套接字误配和配置隐私。验证 OpenSSH 互通、锁箱审批和超时。[重开历史][testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes]核对用途与结果，损坏时拒签。 |
| SSH 身份 | [损坏条目][testAgentStartsWithDamagedKeyAndRefreshesAfterRemoval]不阻塞代理启动和其他选钥文件。[CLI 与 MCP][testSSHCapabilitiesAndScopeAgreeOnInvalidAndRepeatedPublicKeys]排除无法唯一匹配的公钥。[认证中新增相同公钥][testAgentIsolatesInvalidKeysAndRefusesDuplicateDuringAuthentication]时不交付签名，清除重复后可重试。 |
| 限钥连接 | [只列批准的公钥][testAgentScopeFiltersIdentitiesAndSignatures]，省略注释。改名、[重新导入或重新解锁][testSSHScopeCannotFollowReimportOrReunlock]后旧连接失效。修改其他密钥无影响，[签名期间撤销配对][testScopedSignatureRequiresLivePairAfterUnrelatedEdit]不交付结果。 |
| 机密信息与登录凭据 | [备份恢复][testCredentialBackupKeepsMultilineSecretAndPublishesOnlyLoginDomain]保留多行原文和备注，自动填充只收录登录域名。[编辑器][testSecretEditorMasksSavedValuesAndHidesOnExit]在离开前台时隐藏内容。[搜索][testSecretContentAndNotesStayOutOfSearch]排除正文和备注。 |
| [环境变量集](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | [编辑器](../macOS/Tests/WorkspaceTests/LibraryTests.swift)默认隐藏已有值。模板只展开一次，检查空引用和字节上限。失效的[详情与菜单](../macOS/Tests/WorkspaceTests/MenuTests.swift)不能复制旧值。 |
| [CLI](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | [参数错误](../CLI/main_test.go)不回显输入。[同名条目][testDuplicateDuringApprovalStopsDeliveryAndGrant]阻止交付。核对[空环境和管道](../CLI/p2_test.go)、[授权范围](../CLI/broker_pairing_test.go)、[分块脱敏][TestRedactorJSONVariantsAcrossEverySplit]与交付方式变更后重新审批。 |
| [GitHub CLI](developer-assets.md#用-zv-gh-运行-github-cli) | 使用 mock broker 和 mock 凭证，真实启动 mock `gh` 脚本，核对[单变量映射与继承清理][TestGHSingleTokenEnvironment]、[限钥代理和 Git 签名配置][TestGHSSHLinkage]、[双路输出脱敏与退出码][TestGHTTYRedaction]。有控制终端时检查[子进程的终端和管道][TestGHOutputDescriptors]。申请前[拦截打印 Token 的命令][TestGHRefusesTokenOutputBeforeBroker]，审批后[复核声明与命令文件][TestGHRechecksProjectAndExecutable]。 |
| [MCP 授权](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | [同项目的两条连接][testHTTPGrantsIdentifySeparateClientsInTheSameProject]分别核对回传范围和撤销结果。[撤销确认框][testConnectionRevokeButtonPresentsConfirmation]取消时保留两条连接，确认后只断开目标连接。[批准后拦截][testBlockedAfterApprovalIsNotPresentedAsUserDenial]保留审批决定。[服务重名][testAmbiguousServiceDuringApprovalDoesNotSendOrChargeRetry]不消耗额度，[SSH 密钥重名][testDuplicateKeyDuringMCPApprovalCannotIssueScope]中止审批。HTTP 目标解析变化或撤权时不发送，超时不自动重发。 |
| MCP HTTP 回传 | [二进制响应][testHTTPBinaryReplyIsBoundedAfterUTF8Repair]修复为 UTF-8 后不超过 1 MiB。[截断][testRedactionBoundsRepairedTextAtCompleteUTF8Scalars]保留完整标量，[脱敏缩短正文][testRedactionKeepsReadAheadPrivateEvenWhenTransferEndsInIt]后不回传预读内容。 |
| [MCP 请求与取消](../CLI/mcp_stream_test.go) | 拒绝重复字段和[含 null 的 SSH 参数][TestMCPRejectsInvalidSSHArguments]。取消按请求编号匹配。[立即重试][TestMCPImmediateRetryWhileCancelledPairingDrains]可以重新配对，旧队列和重复取消不会多弹窗。撤权后丢弃迟到结果。[主命令退出][TestScopedCommandCannotLeaveBackgroundWorkAfterExit]清理同组任务，[桥接终止][TestMCPTerminationStopsChildAndBacklog]清空队列。 |

### Activity · 活动记录

| 流程 | 本机回归重点 |
| --- | --- |
| [关联活动][testActivityScopesUseStableIdentityAndIntersectWithFilters] | 条目、授权与连接按编号筛选。[相同密钥与报文][testScopedSSHActivityLinksOnlyItsOwnSigningAttempts]按选钥申请区分签名。[逐层返回][testNestedActivityLinksRestoreEachScopeWithoutReplayingDecisions]恢复筛选和选择，[侧栏切换][testSidebarLeavesLinkedPagesAndKeepsMainActivitySelection]回到全箱列表。 |
| [列表与详情](../macOS/Tests/WorkspaceTests/ActivityTests.swift) | [区分授权决定和执行结果][testActivityKeepsDecisionSeparateFromExecution]。中英文、窄窗口、辅助功能摘要、键盘导航和[锁箱清空][testActivityWorkspaceRendersAndClearsOnLock]。 |
| [权限追溯][testActivityShortcutOpensOnlyTheMostSpecificCurrentAccess] | 从申请打开匹配的授权。取消撤销后返回原行，确认撤销后旧入口失效。历史损坏分别提示修复。 |
| 审计保留范围 | [SSH][testSSHHistoryRetainsLatestCompletedRequestsOnceEach] 超限后每个请求只留一个最终结果。[CLI 与 MCP][testRuleCanBeTracedAndRevokedAfterOriginalApprovalLeavesAudit] 共用上限。长期规则原申请移出后，复用仍关联原编号，撤销后重新审批。 |
| [权限到期与恢复](../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift) | 申请写入失败时不弹窗。重开不重放，切换会话取消在途请求。[长期规则不可读][testUnreadableRulesPreserveRevocationButCannotAuthorizeDelivery]时仍可撤销会话授权。断连后隐藏旧授权。 |

## 交付边界

[签名测试](../scripts/test-signing.py)用 mock 应用验证文件不可执行、CLI 被符号链接替换、多余扩展、AutoFill 声明缺失和权限越界。临时签名双架构 mock 程序，验证能识别仅一个架构使用开发云环境的错误。正式签名与公证仍按[分发验收](release/README.md)单独检查。

macOS 全量 XCTest 偶发 `contactsd.persistence` 连接报错。已在 Core 和工作区确认测试发现阶段的 `_allSubclasses` 枚举会触发 `ContactsUICore` 初始化。单跑对应测试类可对照排查。应用运行时或其他数据库的错误需单独定位。

真实邀请投递、服务器撤权和系统认证仍需[签名设备验证](shared-vault/README.md#mac-真机验收)。[MCP HTTP 代理](developer-assets.md#mcp-服务)放行后，系统连接时可能再次解析地址。第三方密码库仅做集成与互通验证，未进行独立密码学审计。

<!-- Generated by scripts/check-audit.py --write -->

[TestGHOutputDescriptors]: ../CLI/gh_test.go#L287
[TestGHRechecksProjectAndExecutable]: ../CLI/gh_test.go#L246
[TestGHRefusesTokenOutputBeforeBroker]: ../CLI/gh_test.go#L77
[TestGHSSHLinkage]: ../CLI/gh_test.go#L168
[TestGHSingleTokenEnvironment]: ../CLI/gh_test.go#L110
[TestGHTTYRedaction]: ../CLI/gh_test.go#L209
[TestMCPImmediateRetryWhileCancelledPairingDrains]: ../CLI/mcp_stream_test.go#L192
[TestMCPRejectsInvalidSSHArguments]: ../CLI/p2_test.go#L316
[TestMCPTerminationStopsChildAndBacklog]: ../CLI/mcp_stream_test.go#L463
[TestRedactorJSONVariantsAcrossEverySplit]: ../CLI/main_test.go#L150
[TestScopedCommandCannotLeaveBackgroundWorkAfterExit]: ../CLI/p2_test.go#L639
[testActivityKeepsDecisionSeparateFromExecution]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L278
[testActivityScopesUseStableIdentityAndIntersectWithFilters]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L157
[testActivityShortcutOpensOnlyTheMostSpecificCurrentAccess]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L536
[testActivityWorkspaceRendersAndClearsOnLock]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L647
[testAgentIsolatesInvalidKeysAndRefusesDuplicateDuringAuthentication]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L1071
[testAgentScopeFiltersIdentitiesAndSignatures]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2256
[testAgentStartsWithDamagedKeyAndRefreshesAfterRemoval]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2629
[testAmbiguousServiceDuringApprovalDoesNotSendOrChargeRetry]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2530
[testApprovalPreviewsEscapeFormattingWithoutChangingDeliveryOrAudit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1733
[testAutomaticSyncOnlyRetriesTransientFailures]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L2654
[testBlockedAfterApprovalIsNotPresentedAsUserDenial]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L301
[testCancellationAfterFirstMergeWriteRollsBackSQLiteAndRetries]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L839
[testCancelledBackupSelectionKeepsCurrentTemporaryUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L872
[testCancelledMergePreservesTargetPreviewAndCanRetry]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L808
[testCloudCopyRemovalIsBoundToPausedVaultAndSession]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L585
[testCloudImportDistinguishesSameNameAndPrefixInBothLanguages]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L551
[testCloudKitBatchesRespectHistoryDespiteReorderedCallbacks]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L762
[testCloudRebuildClearsOnlyTheReplacedWorkspace]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L716
[testConcurrentPasswordHeadsRequireChoiceAndMergeOnResolve]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L554
[testConfirmedTipLossSurvivesPauseAndCannotBeForgottenByRemovingOrChangingBackend]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L166
[testConnectionRevokeButtonPresentsConfirmation]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L865
[testConnectionSetupSectionsWithLocalAgentOnAndOff]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1017
[testCredentialBackupKeepsMultilineSecretAndPublishesOnlyLoginDomain]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L85
[testCredentialRevealIsBoundToCurrentDetailAndExpires]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1845
[testDamagedOrMissingTipCannotExposeAnEarlierCredential]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L303
[testDetailAccessDropsLateVerificationAndAllowsFreshRetry]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1801
[testDuplicateDuringApprovalStopsDeliveryAndGrant]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2491
[testDuplicateKeyDuringMCPApprovalCannotIssueScope]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2557
[testEntryActionsExpireAfterRelockOrRevisionChangeAndFreshDeletionWorks]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L1732
[testEnvironmentHistoryReportsRestrictionsForEachRevision]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L605
[testFirstImportRejectsKeyReplacementWithinOneBatch]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L303
[testFreshExportAuthorizationAndConflictingArchiveCannotOverwriteLocalData]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L498
[testFullDatabaseRollsBackMergeAndPreservesPreviousSnapshot]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L900
[testHTTPBinaryReplyIsBoundedAfterUTF8Repair]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1411
[testHTTPGrantsIdentifySeparateClientsInTheSameProject]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L977
[testHiddenHistoryCanResumeAcrossSyncAndBackupMerge]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L268
[testImportKeepsConcurrentDrivePasswordsUntilExplicitResolution]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L400
[testImportRejectsLateRevisionAfterCancelOrAccountChangeAndCanRetry]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L893
[testIncompleteLocalHistoryCannotReachBackend]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L98
[testInvalidScopeNamesCannotPromptForUnlock]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2471
[testKeepingDeletionRequiresTheSelectedCurrentConflictBranch]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L571
[testLateDismissalCannotCancelNewRestoreOrItsTemporaryUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L650
[testLibraryGroupsHardwareAndSoftwareKeysAndOmitsDeletedItems]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L113
[testLockedSSHRequestUsesFreshApprovalAndPersistsEncryptedOutcomes]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L706
[testNestedActivityLinksRestoreEachScopeWithoutReplayingDecisions]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L181
[testOfflineInventoryRejectsLossDamageAndSubstitutionUntilRestored]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L333
[testPaletteChoiceExpiresOnDeletionLockAndSessionReplacement]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L121
[testPalettePrioritizesWorkspaceNamesInBothLanguages]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L667
[testPaletteWindowRoutesKeysAfterResultChanges]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L682
[testPasskeyIndexMustIdentifyTheSealedCredentialBeforeSigning]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L580
[testPasswordConfirmationUsesTheSameBytesAsUnlock]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L419
[testPrivateKeysAreImmutableAcrossEditsDeletionHistoryAndReplay]: ../Core/Tests/VaultCoreTests/VaultStoreTests.swift#L177
[testRebuildingVaultRetiresLocalAccessAndPreservesPendingPasskey]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L717
[testRecentNavigationKeepsRowsStableUntilReopening]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L260
[testRecentWindowKeyboardNavigation]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L152
[testRedactionBoundsRepairedTextAtCompleteUTF8Scalars]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1429
[testRedactionKeepsReadAheadPrivateEvenWhenTransferEndsInIt]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L1452
[testReenableAfterCloudRemovalPreservesAuthenticatedUnavailableItems]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L235
[testRestoreWithDifferentVaultKeyCannotRemoveProviderJournal]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L775
[testRuleCanBeTracedAndRevokedAfterOriginalApprovalLeavesAudit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L769
[testSSHCapabilitiesAndScopeAgreeOnInvalidAndRepeatedPublicKeys]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2578
[testSSHHistoryRetainsLatestCompletedRequestsOnceEach]: ../Core/Tests/VaultCoreTests/LocalUnlockTests.swift#L794
[testSSHScopeCannotFollowReimportOrReunlock]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2602
[testSameNameBackupReplacementReopensOnlyRestoredContents]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L735
[testSameNameCloudReplacementRetiresDetachedSessionAndWorkspace]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L764
[testSameNameCloudVaultsRequireIDAndImportOnlyTheSelectedHistory]: ../Core/Tests/VaultCoreTests/GoogleDriveSyncTests.swift#L928
[testScopedSSHActivityLinksOnlyItsOwnSigningAttempts]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L1246
[testScopedSignatureRequiresLivePairAfterUnrelatedEdit]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L2629
[testSecretContentAndNotesStayOutOfSearch]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L942
[testSecretEditorMasksSavedValuesAndHidesOnExit]: ../macOS/Tests/WorkspaceTests/LibraryTests.swift#L382
[testSidebarLeavesLinkedPagesAndKeepsMainActivitySelection]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L208
[testStaleBoxCannotReadOrPauseSameNameSync]: ../Core/Tests/VaultCoreTests/SyncBackendTests.swift#L77
[testStorageFullUsesAppLanguageAndDiscardsFailedExport]: ../macOS/Tests/WorkspaceTests/BackupExportTests.swift#L61
[testSuspendingProviderDuringSigningDiscardsTheResult]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L312
[testUnlockExplainsWhatTheRequestCanDoBeforeFurtherApproval]: ../macOS/Tests/WorkspaceTests/ActivityTests.swift#L42
[testUnreadableBoxIsIsolatedDuringDiscoveryButBlocksExclusionChecks]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L549
[testUnreadableRulesPreserveRevocationButCannotAuthorizeDelivery]: ../Core/Tests/VaultCoreTests/CLIAuthorizationTests.swift#L978
[testUnverifiedHistorySuspendsOnlyItsProviderAndRecoversPendingRegistration]: ../Core/Tests/VaultCoreTests/ProviderTests.swift#L232
[testUnverifiedInventoryKeepsSourceReadOnlyAndAllowsIndependentRecovery]: ../macOS/Tests/WorkspaceTests/UnlockWindowTests.swift#L488
