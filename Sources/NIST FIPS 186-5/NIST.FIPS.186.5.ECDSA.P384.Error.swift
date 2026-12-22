extension NIST.FIPS.`186`.`5`.ECDSA.P384 {

    @frozen public enum Error: Swift.Error, Equatable {

        case coordinateLength(Int)

        case encoding

        case coordinate

        case notOnCurve

        case signatureLength(Int)
    }
}

extension NIST.FIPS.`186`.`5`.ECDSA.P384.Error: Swift.Hashable {}
