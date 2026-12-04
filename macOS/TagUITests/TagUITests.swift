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
        XCTAssertTrue(element("entryRow.服务上线清单").exists)
        XCTAssertFalse(element("entryRow.本地开发环境").exists)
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
        XCTAssertTrue(element("entryRow.代码托管").exists)
        XCTAssertFalse(element("entryRow.服务上线清单").exists)
        element("tagGroup.untagged").click()
        XCTAssertTrue(element("entryRow.交接备忘").exists)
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
        let copyETH = app.buttons["复制 ETH 收款地址"]
        XCTAssertTrue(copyETH.waitForExistence(timeout: 4))
        copyETH.click()
        XCTAssertTrue(app.buttons["复制 SOL 收款地址"].exists)
        XCTAssertTrue(app.buttons["复制 BTC 收款地址"].exists)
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
        let unavailable = app.descendants(matching: .any).matching(identifier: "wallet.recoveryUnavailable").firstMatch
        let setup = app.descendants(matching: .any).matching(identifier: "wallet.recoverySetup").firstMatch
        XCTAssertTrue(unavailable.exists || setup.exists)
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
        if !app.buttons["生成新密钥"].exists {
            element("ssh.storage").click()
            app.menuItems["软件密钥"].firstMatch.click()
        }
        app.buttons["生成新密钥"].click()
        let comment = app.textFields["ssh.comment"]
        XCTAssertTrue(comment.exists)
        comment.click()
        comment.typeText("Fixture Name")
        XCTAssertEqual(comment.value as? String, "Fixture Name")
        element("form.save").click()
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
            setup.click()
            let sheet = app.sheets.firstMatch
            XCTAssertTrue(sheet.staticTexts["启用本箱生物识别"].waitForExistence(timeout: 4))
            XCTAssertTrue(sheet.secureTextFields.firstMatch.exists)
        }
    }
}
