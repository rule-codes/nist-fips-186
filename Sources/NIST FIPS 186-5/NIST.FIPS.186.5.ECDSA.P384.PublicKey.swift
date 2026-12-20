internal import Byte
internal import NIST_FIPS_180_4

extension NIST.FIPS.`186`.`5`.ECDSA.P384 {

    @frozen public struct PublicKey: Sendable, Hashable {

        public let x: [UInt8]

        public let y: [UInt8]

        let point: Point

        public init(x: [UInt8], y: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) {
            guard x.count == 48 else { throw .coordinateLength(x.count) }
            guard y.count == 48 else { throw .coordinateLength(y.count) }
            let field = Modulus.field.m
            let lx = Limbs(bigEndian: x)
            let ly = Limbs(bigEndian: y)
            guard lx.isLess(than: field), ly.isLess(than: field) else { throw .coordinate }
            guard let point = Point(x: lx, y: ly) else { throw .notOnCurve }
            self.x = x
            self.y = y
            self.point = point
        }

        public init(uncompressed bytes: [UInt8]) throws(NIST.FIPS.`186`.`5`.ECDSA.P384.Error) {
            guard bytes.count == 97, bytes[0] == 0x04 else { throw .encoding }
            try self.init(x: Array(bytes[1..<49]), y: Array(bytes[49..<97]))
        }
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P384.PublicKey {

    public var uncompressed: [UInt8] { [0x04] + x + y }

    public func isValidSignature(_ signature: NIST.FIPS.`186`.`5`.ECDSA.P384.Signature, for message: [UInt8]) -> Bool {
        let digest = NIST.FIPS.`180`.`4`.SHA384.digest(message.map(Byte.init(_:))).bytes.map(\.underlying)
        return isValidSignature(signature, digest: digest)
    }

    public func isValidSignature(_ signature: NIST.FIPS.`186`.`5`.ECDSA.P384.Signature, digest: [UInt8]) -> Bool {
        typealias Limbs = NIST.FIPS.`186`.`5`.ECDSA.P384.Limbs
        typealias Point = NIST.FIPS.`186`.`5`.ECDSA.P384.Point
        let order = NIST.FIPS.`186`.`5`.ECDSA.P384.Modulus.order

        let r = Limbs(bigEndian: signature.r)
        let s = Limbs(bigEndian: signature.s)
        guard !r.isZero, !s.isZero, r.isLess(than: order.m), s.isLess(than: order.m) else { return false }

        let leftmost = Array(digest.prefix(48))
        var e = Limbs(bigEndian: [UInt8](repeating: 0, count: 48 - leftmost.count) + leftmost)
        if !e.isLess(than: order.m) {
            e = e.subtracting(order.m).difference
        }

        let w = order.invert(order.montgomery(s))
        let u1 = order.multiply(e, w)
        let u2 = order.multiply(r, w)

        let g = Point.generator
        let q = point
        let gq = g.adding(q)
        var sum = Point.infinity
        for index in stride(from: 383, through: 0, by: -1) {
            sum = sum.doubled()
            switch (u1.bit(index), u2.bit(index)) {
            case (true, true): sum = sum.adding(gq)
            case (true, false): sum = sum.adding(g)
            case (false, true): sum = sum.adding(q)
            case (false, false): break
            }
        }

        guard !sum.isInfinity else { return false }
        var x = sum.affineX
        if !x.isLess(than: order.m) {
            x = x.subtracting(order.m).difference
        }
        return x == r
    }
}
