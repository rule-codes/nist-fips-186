extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

    @frozen public struct Signature: Sendable, Hashable {

        public let r: [UInt8]

        public let s: [UInt8]

        public init(r: [UInt8], s: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            self.r = try Self.component(r)
            self.s = try Self.component(s)
        }

        init(r: Limbs, s: Limbs) {
            self.r = r.bigEndian
            self.s = s.bigEndian
        }

        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) {
            guard bytes.count == 64 else { throw .signatureLength(bytes.count) }
            self.r = Array(bytes[0..<32])
            self.s = Array(bytes[32..<64])
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Signature {

    public var rawRepresentation: [UInt8] { r + s }

    private static func component(_ bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P256.Error) -> [UInt8] {
        guard bytes.count != 32 else { return bytes }
        let significant = bytes.drop { $0 == 0 }
        guard significant.count <= 32 else { throw .signatureLength(significant.count) }
        return [UInt8](repeating: 0, count: 32 - significant.count) + significant
    }
}
