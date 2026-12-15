extension NIST.FIPS.`186`.`5`.ECDSA.P384 {

    @frozen public struct Signature: Sendable, Hashable {

        public let r: [UInt8]

        public let s: [UInt8]

        public init(r: [UInt8], s: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) {
            self.r = try Self.component(r)
            self.s = try Self.component(s)
        }

        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) {
            guard bytes.count == 96 else { throw .signatureLength(bytes.count) }
            self.r = Array(bytes[0..<48])
            self.s = Array(bytes[48..<96])
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P384.Signature {

    public var rawRepresentation: [UInt8] { r + s }

    private static func component(_ bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) -> [UInt8] {
        guard bytes.count != 48 else { return bytes }
        let significant = bytes.drop { $0 == 0 }
        guard significant.count <= 48 else { throw .signatureLength(significant.count) }
        return [UInt8](repeating: 0, count: 48 - significant.count) + significant
    }
}
