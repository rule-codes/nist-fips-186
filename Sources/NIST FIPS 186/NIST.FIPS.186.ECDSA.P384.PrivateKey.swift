internal import CPU

extension NIST.FIPS.`186`.ECDSA.P384 {

    @frozen public struct PrivateKey {

        public let publicKey: PublicKey

        let scalar: Limbs

        public init(rawRepresentation bytes: [UInt8]) throws(NIST.FIPS.`186`.ECDSA.P384.Error) {
            guard bytes.count == 48 else { throw .scalarLength(bytes.count) }
            CPU.Secret.mark(bytes.span.bytes)
            let scalar = Limbs(bigEndian: bytes)
            guard CPU.Secret.release(scalar.union) != 0,
                CPU.Secret.release(scalar.subtracting(Modulus.order.m).borrow) == 1
            else { throw .scalar }
            let affine = Point.generator.multiplied(by: scalar).affine
            let x = affine.x.released
            let y = affine.y.released
            self.publicKey = PublicKey(x: x.bigEndian, y: y.bigEndian, point: try Point(x: x, y: y))
            self.scalar = scalar
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.PrivateKey {

    public var rawRepresentation: [UInt8] { scalar.marked.bigEndian }
}

extension NIST.FIPS.`186`.ECDSA.P384.PrivateKey: Swift.Hashable {

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.publicKey == rhs.publicKey
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(publicKey)
    }
}
