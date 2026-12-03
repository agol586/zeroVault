import XCTest

final class TagUITests: XCTestCase {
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
        field.typeText("review,Review")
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
}
