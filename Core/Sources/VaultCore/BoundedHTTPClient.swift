import Foundation

/// One request per session. No redirects, shared credentials, cookies or cache.
/// Callers must decide whether a truncated body is safe to use.
struct BoundedHTTPClient: Sendable {
    var protocolClasses: [AnyClass]?

    func send(_ request: URLRequest, limit: Int) async throws -> (HTTPURLResponse, Data, Bool) {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.urlCredentialStorage = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = 60
        if let protocolClasses { configuration.protocolClasses = protocolClasses }
        let transfer = Transfer()
        return try await withTaskCancellationHandler {
            try Task.checkCancellation()
            return try await withCheckedThrowingContinuation { continuation in
                let queue = OperationQueue()
                queue.maxConcurrentOperationCount = 1
                let delegate = BoundedDelegate(limit: limit, continuation: continuation)
                let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: queue)
                transfer.start(session.dataTask(with: request))
                session.finishTasksAndInvalidate()
            }
        } onCancel: { transfer.cancel() }
    }

    private final class BoundedDelegate: NSObject, URLSessionDataDelegate, @unchecked Sendable {
        private let limit: Int
        private var continuation: CheckedContinuation<(HTTPURLResponse, Data, Bool), Error>?
        private var response: HTTPURLResponse?
        private var data = Data()
        private var truncated = false

        init(limit: Int, continuation: CheckedContinuation<(HTTPURLResponse, Data, Bool), Error>) {
            self.limit = max(0, limit)
            self.continuation = continuation
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            guard let http = response as? HTTPURLResponse else {
                completionHandler(.cancel)
                return
            }
            self.response = http
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
            let remaining = limit - data.count
            if chunk.count > remaining {
                if remaining > 0 { data.append(chunk.prefix(remaining)) }
                truncated = true
                dataTask.cancel()
            } else {
                data.append(chunk)
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
            defer { continuation = nil }
            guard let continuation else { return }
            if let http = response, truncated, (error as? URLError)?.code == .cancelled {
                continuation.resume(returning: (http, data, true))
            } else if let error {
                continuation.resume(throwing: error)
            } else if let http = response {
                continuation.resume(returning: (http, data, truncated))
            } else {
                continuation.resume(throwing: URLError(.badServerResponse))
            }
        }
    }

    // Cancellation may arrive before the delegate has installed its continuation.
    private final class Transfer: @unchecked Sendable {
        private let lock = NSLock()
        private var task: URLSessionDataTask?
        private var cancelled = false

        func start(_ task: URLSessionDataTask) {
            let stopped = lock.withLock {
                self.task = task
                return cancelled
            }
            if stopped { task.cancel() } else { task.resume() }
        }

        func cancel() {
            let current = lock.withLock {
                cancelled = true
                return task
            }
            current?.cancel()
        }
    }
}
