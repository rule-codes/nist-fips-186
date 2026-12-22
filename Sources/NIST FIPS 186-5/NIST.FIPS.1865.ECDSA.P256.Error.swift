extension NIST.FIPS.`1865`.ECDSA.P256 {

    @frozen public enum Error: Swift.Error, Sendable, Equatable {

        case coordinateLength(Int)

        case encoding

        case coordinate

        case notOnCurve

        case signatureLength(Int)

        case scalarLength(Int)

        case scalar

        case infinity
    }
}
