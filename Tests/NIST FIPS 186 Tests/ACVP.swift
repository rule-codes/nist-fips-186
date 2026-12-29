import Testing

enum ACVP {

    static let repository = "https://github.com/usnistgov/ACVP-Server"
    static let commit = "3adf0837732eab0f801b387692b2db2166687208"
    static let licence = "the notice of NIST, the source, with a copy in Fixtures/ACVP LICENSE"

    enum Curve: Sendable {
        case p256
        case p384
    }

    enum Hash: Sendable {
        case sha224
        case sha256
        case sha384
        case sha512
    }

    struct Verification: Sendable, CustomTestStringConvertible {
        let id: Int
        let curve: Curve
        let hash: Hash
        let reason: String
        let message: String
        let x: String
        let y: String
        let r: String
        let s: String
        let valid: Bool

        var testDescription: String { "\(id): \(curve) \(hash) \(reason)" }
    }

    struct Signing: Sendable, CustomTestStringConvertible {
        let id: Int
        let curve: Curve
        let hash: Hash
        let message: String
        let d: String
        let x: String
        let y: String
        let k: String
        let r: String
        let s: String

        var testDescription: String { "\(id): \(curve) \(hash)" }
    }

    struct KeyCheck: Sendable, CustomTestStringConvertible {
        let id: Int
        let curve: Curve
        let reason: String
        let x: String
        let y: String
        let valid: Bool

        var testDescription: String { "\(id): \(curve) \(reason)" }
    }

    struct KeyPair: Sendable, CustomTestStringConvertible {
        let id: Int
        let curve: Curve
        let d: String
        let x: String
        let y: String

        var testDescription: String { "\(id): \(curve)" }
    }

    enum Signature {}

    enum Key {}
}
