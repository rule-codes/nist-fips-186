import Testing

@testable import NIST_FIPS_186

extension NIST.FIPS.`186`.ECDSA.P384.Point {
    @Suite
    struct Test {

        typealias Point = NIST.FIPS.`186`.ECDSA.P384.Point

        @Test
        func `infinity is told apart from the base point`() {
            #expect(Point.infinity.isInfinity)
            #expect(Point.generator.multiplied(by: .zero).isInfinity)
            #expect(!Point.generator.isInfinity)
        }
    }
}
