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
            var rest = bytes.prefix(48).reversed().makeIterator()
            func word() -> UInt64 {
                var word: UInt64 = 0
                for shift in stride(from: UInt64(0), to: 64, by: 8) {
                    guard let byte = rest.next() else { break }
                    word |= UInt64(byte) << shift
                }
                return word
            }
            self.init(word(), word(), word(), word(), word(), word())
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
        func append(_ word: UInt64) {
            for shift in stride(from: 56, through: 0, by: -8) {
                bytes.append(UInt8(truncatingIfNeeded: word >> shift))
            }
        }
        append(l5)
        append(l4)
        append(l3)
        append(l2)
        append(l1)
        append(l0)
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
        typealias Word = NIST.FIPS.`186`.ECDSA.P256.Limbs
        let (w0, c0) = Word.add(l0, other.l0, 0)
        let (w1, c1) = Word.add(l1, other.l1, c0)
        let (w2, c2) = Word.add(l2, other.l2, c1)
        let (w3, c3) = Word.add(l3, other.l3, c2)
        let (w4, c4) = Word.add(l4, other.l4, c3)
        let (w5, c5) = Word.add(l5, other.l5, c4)
        return (Self(w0, w1, w2, w3, w4, w5), c5)
    }

    func subtracting(_ other: Self) -> (difference: Self, borrow: UInt64) {
        typealias Word = NIST.FIPS.`186`.ECDSA.P256.Limbs
        let (w0, c0) = Word.subtract(l0, other.l0, 0)
        let (w1, c1) = Word.subtract(l1, other.l1, c0)
        let (w2, c2) = Word.subtract(l2, other.l2, c1)
        let (w3, c3) = Word.subtract(l3, other.l3, c2)
        let (w4, c4) = Word.subtract(l4, other.l4, c3)
        let (w5, c5) = Word.subtract(l5, other.l5, c4)
        return (Self(w0, w1, w2, w3, w4, w5), c5)
    }
}
