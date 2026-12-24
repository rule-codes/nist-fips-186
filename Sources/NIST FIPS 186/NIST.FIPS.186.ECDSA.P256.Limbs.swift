internal import CPU

extension NIST.FIPS.`186`.ECDSA.P256 {

    @usableFromInline struct Limbs: Sendable, Hashable {
        var l0: UInt64
        var l1: UInt64
        var l2: UInt64
        var l3: UInt64

        init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
        }

        init(bigEndian bytes: [UInt8]) {
            precondition(bytes.count == 32)
            func word(_ index: Int) -> UInt64 {
                var word: UInt64 = 0
                for byte in bytes[(24 - 8 * index)..<(32 - 8 * index)] {
                    word = word << 8 | UInt64(byte)
                }
                return word
            }
            self.init(word(0), word(1), word(2), word(3))
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.Limbs {

    static let zero = Self(0, 0, 0, 0)

    subscript(index: Int) -> UInt64 {
        get {
            switch index {
            case 0: l0
            case 1: l1
            case 2: l2
            default: l3
            }
        }
        set {
            switch index {
            case 0: l0 = newValue
            case 1: l1 = newValue
            case 2: l2 = newValue
            default: l3 = newValue
            }
        }
    }

    var union: UInt64 { l0 | l1 | l2 | l3 }

    var isZero: Bool { union == 0 }

    var marked: Self {
        Self(CPU.Secret.mark(l0), CPU.Secret.mark(l1), CPU.Secret.mark(l2), CPU.Secret.mark(l3))
    }

    var released: Self {
        Self(CPU.Secret.release(l0), CPU.Secret.release(l1), CPU.Secret.release(l2), CPU.Secret.release(l3))
    }

    var bigEndian: [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(32)
        for index in stride(from: 3, through: 0, by: -1) {
            let word = self[index]
            for shift in stride(from: 56, through: 0, by: -8) {
                bytes.append(UInt8(truncatingIfNeeded: word >> UInt64(shift)))
            }
        }
        return bytes
    }

    func selecting(_ other: Self, where mask: UInt64) -> Self {
        Self(
            l0 ^ (mask & (l0 ^ other.l0)),
            l1 ^ (mask & (l1 ^ other.l1)),
            l2 ^ (mask & (l2 ^ other.l2)),
            l3 ^ (mask & (l3 ^ other.l3))
        )
    }

    func bit(_ index: Int) -> Bool {
        self[index / 64] >> UInt64(index % 64) & 1 == 1
    }

    func mask(bit index: Int) -> UInt64 {
        0 &- (self[index / 64] >> UInt64(index % 64) & 1)
    }

    func isLess(than other: Self) -> Bool {
        subtracting(other).borrow == 1
    }

    func reduced(below m: Self) -> Self {
        let (difference, borrow) = subtracting(m)
        return difference.selecting(self, where: 0 &- borrow)
    }

    func adding(_ other: Self) -> (sum: Self, carry: UInt64) {
        var sum = Self.zero
        var carry: UInt64 = 0
        for index in 0..<4 {
            (sum[index], carry) = Self.add(self[index], other[index], carry)
        }
        return (sum, carry)
    }

    func subtracting(_ other: Self) -> (difference: Self, borrow: UInt64) {
        var difference = Self.zero
        var borrow: UInt64 = 0
        for index in 0..<4 {
            (difference[index], borrow) = Self.subtract(self[index], other[index], borrow)
        }
        return (difference, borrow)
    }
}

extension NIST.FIPS.`186`.ECDSA.P256.Limbs {

    static func add(_ a: UInt64, _ b: UInt64, _ carry: UInt64) -> (sum: UInt64, carry: UInt64) {
        let sum = a &+ b &+ carry
        return (sum, ((a & b) | ((a | b) & ~sum)) >> 63)
    }

    static func subtract(_ a: UInt64, _ b: UInt64, _ borrow: UInt64) -> (difference: UInt64, borrow: UInt64) {
        let difference = a &- b &- borrow
        return (difference, ((~a & b) | (~(a ^ b) & difference)) >> 63)
    }

    static func multiplyAdd(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> (high: UInt64, low: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (low, first) = add(product.low, c, 0)
        let (total, second) = add(low, d, 0)
        return (product.high &+ first &+ second, total)
    }
}
