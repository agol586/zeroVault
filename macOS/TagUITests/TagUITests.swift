import XCTest

final class TagUITests: XCTestCase {
    private func enterASCII(_ text: String, in field: XCUIElement) {
        for character in text {
            field.typeKey(character.lowercased(), modifierFlags: character.isUppercase ? .shift : [])
        }
    }

    func testFilterEditSaveAndLock() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["--tag-sample"]
        app.launch()
        func element(_ id: String) -> XCUIElement {
            app.descendants(matching: .any).matching(identifier: id).firstMatch
        }
        let production = element("tagGroup.name.生产")
        XCTAssertTrue(production.waitForExistence(timeout: 12))
        production.click()
        XCTAssertTrue(element("entryRow.本地开发环境").waitForNonExistence(timeout: 4))
        XCTAssertTrue(element("entryRow.服务上线清单").exists)
        element("entryRow.代码托管").click()
        let screenshot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())
        screenshot.name = "生产分组"
        screenshot.lifetime = .keepAlways
        add(screenshot)
        element("entry.edit").click()
        let field = app.textFields["entry.tags"]
        XCTAssertTrue(field.waitForExistence(timeout: 4))
        field.click()
        field.typeKey("a", modifierFlags: .command)
        enterASCII("review,Review", in: field)
        element("form.save").click()
        let review = element("tagGroup.name.review")
        XCTAssertTrue(review.waitForExistence(timeout: 5))
        XCTAssertFalse(element("entryRow.代码托管").exists)
        review.click()
        XCTAssertTrue(element("entryRow.代码托管").waitForExistence(timeout: 4))
        XCTAssertFalse(element("entryRow.服务上线清单").exists)
        element("tagGroup.untagged").click()
        XCTAssertTrue(element("entryRow.交接备忘").waitForExistence(timeout: 4))
        XCTAssertFalse(element("entryRow.代码托管").exists)
        app.typeKey("l", modifierFlags: .command)
        XCTAssertFalse(production.waitForExistence(timeout: 1))
    }

    func testProWalletAndGlobalShortcuts() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["--pro-sample"]
        app.launch()
        let title = "Main Cold Treasury (24-Word BIP-39)"
        let wallet = app.descendants(matching: .any).matching(identifier: "entryRow." + title).firstMatch
        XCTAssertTrue(wallet.waitForExistence(timeout: 12))

        app.typeKey("k", modifierFlags: .command)
        let search = app.textFields["commands.search"]
        XCTAssertTrue(search.waitForExistence(timeout: 4))
        search.typeText("Main Cold Treasury")
        search.typeKey(.return, modifierFlags: [])
        let exampleLabel = app.descendants(matching: .any).matching(identifier: "wallet.sample").firstMatch
        XCTAssertTrue(exampleLabel.waitForExistence(timeout: 4))
        XCTAssertTrue(app.staticTexts["ETH-DEMO-ADDRESS"].exists)
        XCTAssertFalse(app.buttons["复制 ETH 收款地址"].exists)
        let screenshot = XCTAttachment(screenshot: app.windows.firstMatch.screenshot())
        screenshot.name = "ZeroVault Pro 钱包"
        screenshot.lifetime = .keepAlways
        add(screenshot)

        app.typeKey("n", modifierFlags: .command)
        let titleField = app.textFields["entry.title"]
        XCTAssertTrue(titleField.waitForExistence(timeout: 4))
        let kind = app.descendants(matching: .any).matching(identifier: "entry.kind").firstMatch
        kind.click()
        app.menuItems["离线 BIP-39 钱包"].firstMatch.click()
        let unavailable = app.descendants(matching: .any).matching(identifier: "wallet.sampleCreationUnavailable").firstMatch
        XCTAssertTrue(unavailable.exists)
        titleField.click()
        titleField.typeText("Wallet Fixture")
        let save = app.descendants(matching: .any).matching(identifier: "form.save").firstMatch
        XCTAssertFalse(save.isEnabled)
        XCTAssertFalse(app.sheets.firstMatch.buttons["复制 BTC 收款地址"].exists)

        app.typeKey("l", modifierFlags: .command)
        XCTAssertFalse(wallet.waitForExistence(timeout: 1))
        XCTAssertFalse(app.textFields["entry.title"].exists)
    }

    func testSoftwareSSHShowsSetupAndPreservesPublicKeyComment() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["--tag-sample"]
        app.launch()
        func element(_ id: String) -> XCUIElement {
            app.descendants(matching: .any).matching(identifier: id).firstMatch
        }
        XCTAssertTrue(element("entryRow.代码托管").waitForExistence(timeout: 12))
        app.typeKey("n", modifierFlags: .command)
        let title = app.textFields["entry.title"]
        XCTAssertTrue(title.waitForExistence(timeout: 4))
        element("entry.kind").click()
        app.menuItems["SSH 私钥"].firstMatch.click()
        title.click()
        title.typeText("SSH Fixture")
        XCTAssertEqual(title.value as? String, "SSH Fixture")
        let source = element("ssh.source")
        let importTab = source.radioButtons["导入"]
        let generateTab = source.radioButtons["生成"]
        let importField = app.secureTextFields["ssh.import.privateKey"]
        let save = element("form.save")
        let generate = app.buttons["生成新密钥"]
        let form = app.sheets.firstMatch.scrollViews.firstMatch
        let certificate = app.buttons["从文件导入配套证书…"]
        XCTAssertTrue(source.exists)
        XCTAssertTrue(element("ssh.storage").exists)
        XCTAssertFalse(importField.exists)
        importTab.click()
        XCTAssertTrue(importField.waitForExistence(timeout: 4))
        XCTAssertTrue(form.frame.contains(importField.frame))
        XCTAssertTrue(form.frame.contains(certificate.frame))
        XCTAssertTrue(app.buttons["从文件导入私钥…"].isHittable)
        XCTAssertFalse(element("ssh.storage").exists)
        XCTAssertFalse(generate.exists)
        XCTAssertFalse(save.isEnabled)

        generateTab.click()
        if !app.buttons["生成新密钥"].exists {
            element("ssh.storage").click()
            app.menuItems["软件密钥"].firstMatch.click()
        }
        XCTAssertFalse(save.isEnabled)
        XCTAssertTrue(generate.isHittable, app.sheets.firstMatch.debugDescription)
        generate.click()
        XCTAssertTrue(save.isEnabled, app.sheets.firstMatch.debugDescription)
        importTab.click()
        XCTAssertTrue(importField.waitForExistence(timeout: 4))
        XCTAssertFalse(save.isEnabled)
        importField.click()
        importField.typeText("ed25519:" + Data(repeating: 1, count: 32).base64EncodedString())
        XCTAssertTrue(save.isEnabled)

        generateTab.click()
        XCTAssertTrue(generate.waitForExistence(timeout: 4))
        XCTAssertFalse(importField.exists)
        XCTAssertFalse(save.isEnabled)
        generate.click()
        let comment = app.textFields["ssh.comment"]
        XCTAssertTrue(comment.exists)
        XCTAssertTrue(form.frame.contains(comment.frame))
        XCTAssertTrue(form.frame.contains(certificate.frame))
        XCTAssertTrue(certificate.isHittable)
        comment.click()
        comment.typeText("Fixture Name")
        XCTAssertEqual(comment.value as? String, "Fixture Name")
        save.click()
        let publicKey = app.staticTexts["ssh.publicKey"]
        XCTAssertTrue(publicKey.waitForExistence(timeout: 5))
        let publicLine = publicKey.value as? String ?? publicKey.label
        XCTAssertTrue(publicLine.hasSuffix(" Fixture Name"), "Actual public key suffix: \(publicLine.suffix(38))")
        XCTAssertEqual(element("ssh.sign").label, "启用生物识别以签名…")

        element("entry.edit").click()
        XCTAssertTrue(comment.waitForExistence(timeout: 4))
        XCTAssertEqual(comment.value as? String, "Fixture Name")
        comment.click()
        comment.typeKey("a", modifierFlags: .command)
        comment.typeText("Updated Fixture")
        element("form.save").click()
        let updatedLine = NSPredicate(format: "value ENDSWITH %@ OR label ENDSWITH %@", " Updated Fixture", " Updated Fixture")
        let updated = XCTNSPredicateExpectation(predicate: updatedLine, object: publicKey)
        XCTAssertEqual(XCTWaiter.wait(for: [updated], timeout: 5), .completed)
        let setup = element("ssh.sign")
        if setup.isEnabled {
            app.buttons["启用生物识别以访问私钥…"].click()
            let sheet = app.sheets.firstMatch
            XCTAssertTrue(sheet.staticTexts["启用本箱生物识别"].waitForExistence(timeout: 4))
            XCTAssertTrue(sheet.secureTextFields.firstMatch.exists)
        } else {
            XCTAssertTrue(app.staticTexts["查看和复制私钥需要支持生物识别的设备"].exists)
        }
    }

    func testDetailBadgesWrapAndKeepEditingReachable() throws {
        continueAfterFailure = false
        let app = XCUIApplication()
        app.launchArguments = ["--tag-sample"]
        app.launch()
        func element(_ id: String) -> XCUIElement {
            app.descendants(matching: .any).matching(identifier: id).firstMatch
        }
        let row = element("entryRow.代码托管")
        XCTAssertTrue(row.waitForExistence(timeout: 12))
        row.click()
        let edit = element("entry.edit")
        edit.click()
        let field = app.textFields["entry.tags"]
        XCTAssertTrue(field.waitForExistence(timeout: 4))
        let tags = ["release readiness alpha", "infra access review", "incident response beta",
                    "developer docs gamma", "access renewal delta"]
        let tagInput = tags.joined(separator: ",")
        field.click()
        field.typeKey("a", modifierFlags: .command)
        field.typeText(tagInput)
        XCTAssertEqual(field.value as? String, tagInput)
        element("form.save").click()

        XCTAssertTrue(field.waitForNonExistence(timeout: 5))
        let window = app.windows.firstMatch
        let screenshot = XCTAttachment(screenshot: window.screenshot())
        screenshot.name = "工作区徽章排版"
        screenshot.lifetime = .keepAlways
        add(screenshot)

        var frames: [CGRect] = []
        for tag in tags {
            let badge = element("entry.detail.tag." + tag)
            XCTAssertTrue(badge.exists)
            XCTAssertGreaterThan(badge.frame.width, 0)
            XCTAssertLessThanOrEqual(badge.frame.maxX, window.frame.maxX)
            frames.append(badge.frame)
        }
        XCTAssertGreaterThan(try XCTUnwrap(frames.last).minY, try XCTUnwrap(frames.first).minY)
        XCTAssertTrue(edit.isHittable)
    }
}
