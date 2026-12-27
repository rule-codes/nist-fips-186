extension NIST.FIPS.`186`.ECDSA.P384 {

    @usableFromInline struct Limbs: Sendable, Hashable {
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
            for byte in bytes.prefix(48) {
                l5 = l5 << 8 | l4 >> 56
                l4 = l4 << 8 | l3 >> 56
                l3 = l3 << 8 | l2 >> 56
                l2 = l2 << 8 | l1 >> 56
                l1 = l1 << 8 | l0 >> 56
                l0 = l0 << 8 | UInt64(byte)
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

    var isZero: Bool { l0 | l1 | l2 | l3 | l4 | l5 == 0 }

    func bit(_ index: Int) -> Bool {
        self[index / 64] &>> UInt64(truncatingIfNeeded: index) & 1 == 1
    }

    func isLess(than other: Self) -> Bool {
        for index in stride(from: 5, through: 0, by: -1) where self[index] != other[index] {
            return self[index] < other[index]
        }
        return false
    }

    func adding(_ other: Self) -> (sum: Self, carry: Bool) {
        var sum = Self.zero
        var carry = false
        for index in 0..<6 {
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
        for index in 0..<6 {
            let (partial, first) = self[index].subtractingReportingOverflow(other[index])
            let (total, second) = partial.subtractingReportingOverflow(borrow ? 1 : 0)
            difference[index] = total
            borrow = first || second
        }
        return (difference, borrow)
    }
}
