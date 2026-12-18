import CryptoKit
import Darwin
import Foundation

/// Each active VEK owns its page so unlocking one region never unpins another.
final class SessionKey {
    private let address: UnsafeMutableRawPointer
    private let size: Int
    init(_ key: SymmetricKey) throws {
        guard key.bitCount == 256 else { throw VaultError.invalid }
        size = Int(getpagesize())
        guard let page = mmap(nil, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0),
              page != MAP_FAILED else { throw VaultError.memory }
        guard mlock(page, size) == 0 else {
            munmap(page, size)
            throw VaultError.memory
        }
        address = page
        key.withUnsafeBytes { bytes in page.copyMemory(from: bytes.baseAddress!, byteCount: 32) }
    }
    func temporaryKey() -> SymmetricKey {
        SymmetricKey(data: UnsafeRawBufferPointer(start: address, count: 32))
    }
    deinit {
        memset_s(address, size, 0, size)
        munlock(address, size)
        munmap(address, size)
    }
}
