import CoreImage
import CryptoKit
import Foundation

/// Out-of-band pairing for shared vaults. A QR code carries an Owner invite or a device's public keys; the people
/// involved still compare the short check code aloud, so a swapped or tampered QR cannot add the wrong key.
public enum SharedPairing {
    private static let prefix = "zvshare1:"
    private enum Kind: String, Codable { case invite, device }
    private struct Payload: Codable {
        let kind: Kind
        let invite: SharedInvite?
        let device: SharedDevicePublicKeys?
    }

    /// Five hex groups of four characters, easy to read aloud.
    public static func checkCode(_ fingerprint: Data) -> String {
        let hex = digest(Data("zerovault.shared.code/1".utf8), fingerprint).hexString.prefix(20)
        return stride(from: 0, to: 20, by: 4).map { String(hex.dropFirst($0).prefix(4)) }.joined(separator: " ")
    }
    public static func checkCode(_ invite: SharedInvite) -> String {
        guard let location = invite.pairingLocation else { return checkCode(invite.ownerFingerprint) }
        return checkCode(digest(invite.ownerFingerprint, Data(invite.vaultID.uuidString.utf8), Data(location.utf8)))
    }
    public static func checkCode(_ keys: SharedDevicePublicKeys) -> String { checkCode(Data(keys.fingerprint.utf8)) }

    private static func encode(_ payload: Payload) throws -> String {
        let body = try sortedJSON(payload)
        let check = digest(body).prefix(4).hexString
        return prefix + body.base64EncodedString() + "." + check
    }
    private static func decode(_ text: String) throws -> Payload {
        let text = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.hasPrefix(prefix), let dot = text.lastIndex(of: "."),
              let body = Data(base64Encoded: String(text[text.index(text.startIndex, offsetBy: prefix.count)..<dot])),
              digest(body).prefix(4).hexString == text[text.index(after: dot)...],
              let payload = try? JSONDecoder().decode(Payload.self, from: body) else { throw SharedVaultError.pairing }
        switch (payload.kind, payload.invite, payload.device) {
        case (.invite, .some, nil), (.device, nil, .some): return payload
        default: throw SharedVaultError.pairing
        }
    }

    public static func encode(_ invite: SharedInvite) throws -> String { try encode(Payload(kind: .invite, invite: invite, device: nil)) }
    public static func encode(_ keys: SharedDevicePublicKeys) throws -> String { try encode(Payload(kind: .device, invite: nil, device: keys)) }

    /// Viewer side: pin the Owner only after the typed or spoken code matches the one derived from the scanned QR.
    public static func acceptInvite(_ text: String, code: String) throws -> SharedInvite {
        guard let invite = try decode(text).invite, invite.ownerFingerprint.count == 32 else { throw SharedVaultError.pairing }
        try require(code, matches: checkCode(invite))
        return invite
    }

    /// Owner side: returns the device keys to pass to `SharedVaultOwner.add` once the code matches.
    public static func acceptDevice(_ text: String, code: String) throws -> SharedDevicePublicKeys {
        guard let keys = try decode(text).device, keys.encryption.count == 32, keys.signing.count == 32 else { throw SharedVaultError.pairing }
        try require(code, matches: checkCode(keys))
        return keys
    }

    private static func require(_ typed: String, matches expected: String) throws {
        let normalize = { (value: String) in value.lowercased().filter { !$0.isWhitespace } }
        guard normalize(typed) == normalize(expected) else { throw SharedVaultError.codeMismatch }
    }

    /// PNG for display next to the check code.
    public static func qrPNG(_ text: String, scale: CGFloat = 8) -> Data? {
        guard let filter = CIFilter(name: "CIQRCodeGenerator") else { return nil }
        filter.setValue(Data(text.utf8), forKey: "inputMessage")
        filter.setValue("M", forKey: "inputCorrectionLevel")
        guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: scale, y: scale)),
              let space = CGColorSpace(name: CGColorSpace.sRGB) else { return nil }
        return CIContext().pngRepresentation(of: output, format: .RGBA8, colorSpace: space)
    }
}

private func digest(_ parts: Data...) -> Data { Data(SHA256.hash(data: parts.reduce(Data(), +))) }
private func sortedJSON<T: Encodable>(_ value: T) throws -> Data {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    return try encoder.encode(value)
}
