extension NIST.FIPS.`186`.`5`.ECDSA.P256 {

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

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {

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

    var isZero: Bool { l0 | l1 | l2 | l3 == 0 }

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

    func selecting(_ other: Self, where condition: Bool) -> Self {
        let mask = 0 &- UInt64(condition ? 1 : 0)
        return Self(
            l0 ^ (mask & (l0 ^ other.l0)),
            l1 ^ (mask & (l1 ^ other.l1)),
            l2 ^ (mask & (l2 ^ other.l2)),
            l3 ^ (mask & (l3 ^ other.l3))
        )
    }

    func bit(_ index: Int) -> Bool {
        self[index / 64] >> UInt64(index % 64) & 1 == 1
    }

    func isLess(than other: Self) -> Bool {
        for index in stride(from: 3, through: 0, by: -1) where self[index] != other[index] {
            return self[index] < other[index]
        }
        return false
    }

    func adding(_ other: Self) -> (sum: Self, carry: Bool) {
        var sum = Self.zero
        var carry = false
        for index in 0..<4 {
            let (partial, first) = self[index].addingReportingOverflow(other[index])
            let (total, second) = partial.addingReportingOverflow(carry ? 1 : 0)
            sum[index] = total
            carry = first || second
        }
        return (sum, carry)
    }

    func subtracting(_ other: Self) -> (difference: Self, borrow: Bool) {
        var difference = Self.zero
        var borrow = false
        for index in 0..<4 {
            let (partial, first) = self[index].subtractingReportingOverflow(other[index])
            let (total, second) = partial.subtractingReportingOverflow(borrow ? 1 : 0)
            difference[index] = total
            borrow = first || second
        }
        return (difference, borrow)
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P256.Limbs {

    static func multiplyAdd(_ a: UInt64, _ b: UInt64, _ c: UInt64, _ d: UInt64) -> (high: UInt64, low: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (low, first) = product.low.addingReportingOverflow(c)
        let (total, second) = low.addingReportingOverflow(d)
        return (product.high &+ (first ? 1 : 0) &+ (second ? 1 : 0), total)
    }
}
