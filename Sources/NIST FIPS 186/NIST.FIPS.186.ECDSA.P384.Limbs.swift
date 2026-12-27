internal import CPU

extension NIST.FIPS.`186`.ECDSA.P384 {

    @usableFromInline struct Limbs: Sendable, Hashable, BitwiseCopyable {
        var l0: UInt64
        var l1: UInt64
        var l2: UInt64
        var l3: UInt64
        var l4: UInt64
        var l5: UInt64

        init(_ l0: UInt64, _ l1: UInt64, _ l2: UInt64, _ l3: UInt64, _ l4: UInt64, _ l5: UInt64) {
            self.l0 = l0
            self.l1 = l1
            self.l2 = l2
            self.l3 = l3
            self.l4 = l4
            self.l5 = l5
        }

        init(bigEndian bytes: [UInt8]) {
            self.init(0, 0, 0, 0, 0, 0)
            let leftmost = bytes.prefix(48)
            var position = leftmost.count
            for byte in leftmost {
                position &-= 1
                self[position / 8] = self[position / 8] << 8 | UInt64(byte)
            }
        }
    }
}

extension NIST.FIPS.`186`.ECDSA.P384.Limbs {

    static let zero = Self(0, 0, 0, 0, 0, 0)

    subscript(index: Int) -> UInt64 {
        get {
            switch index {
            case 0: l0
            case 1: l1
            case 2: l2
            case 3: l3
            case 4: l4
            default: l5
            }
        }
        set {
            switch index {
            case 0: l0 = newValue
            case 1: l1 = newValue
            case 2: l2 = newValue
            case 3: l3 = newValue
            case 4: l4 = newValue
            default: l5 = newValue
            }
        }
    }

    var union: UInt64 { l0 | l1 | l2 | l3 | l4 | l5 }

    var isZero: Bool { union == 0 }

    var marked: Self {
        Self(
            CPU.Secret.mark(l0),
            CPU.Secret.mark(l1),
            CPU.Secret.mark(l2),
            CPU.Secret.mark(l3),
            CPU.Secret.mark(l4),
            CPU.Secret.mark(l5)
        )
    }

    var released: Self {
        Self(
            CPU.Secret.release(l0),
            CPU.Secret.release(l1),
            CPU.Secret.release(l2),
            CPU.Secret.release(l3),
            CPU.Secret.release(l4),
            CPU.Secret.release(l5)
        )
    }

    var bigEndian: [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(48)
        for index in stride(from: 5, through: 0, by: -1) {
            let word = self[index]
            for shift in stride(from: 56, through: 0, by: -8) {
                bytes.append(UInt8(truncatingIfNeeded: word >> shift))
            }
        }
        return bytes
    }

    func selecting(_ other: Self, where mask: UInt64) -> Self {
        Self(
            l0 ^ (mask & (l0 ^ other.l0)),
            l1 ^ (mask & (l1 ^ other.l1)),
            l2 ^ (mask & (l2 ^ other.l2)),
            l3 ^ (mask & (l3 ^ other.l3)),
            l4 ^ (mask & (l4 ^ other.l4)),
            l5 ^ (mask & (l5 ^ other.l5))
        )
    }

    func bit(_ index: Int) -> Bool {
        self[index / 64] &>> UInt64(truncatingIfNeeded: index) & 1 == 1
    }

    func mask(bit index: Int) -> UInt64 {
        0 &- (self[index / 64] &>> UInt64(truncatingIfNeeded: index) & 1)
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
        for index in 0..<6 {
            (sum[index], carry) = NIST.FIPS.`186`.ECDSA.P256.Limbs.add(self[index], other[index], carry)
        }
        return (sum, carry)
    }

    func subtracting(_ other: Self) -> (difference: Self, borrow: UInt64) {
        var difference = Self.zero
        var borrow: UInt64 = 0
        for index in 0..<6 {
            (difference[index], borrow) = NIST.FIPS.`186`.ECDSA.P256.Limbs.subtract(self[index], other[index], borrow)
        }
        return (difference, borrow)
    }
}
