extension NIST.FIPS.`186`.ECDSA {

    protocol Field {
        associatedtype Element

        func add(_ a: Element, _ b: Element) -> Element

        func subtract(_ a: Element, _ b: Element) -> Element

        func multiply(_ a: Element, _ b: Element) -> Element
    }
}

extension NIST.FIPS.`186`.ECDSA.Field {

    func doubled(
        _ point: (x: Element, y: Element, z: Element),
        b: Element
    ) -> (x: Element, y: Element, z: Element) {
        let (x, y, z) = point
        var t0 = multiply(x, x)
        let t1 = multiply(y, y)
        var t2 = multiply(z, z)
        var t3 = multiply(x, y)
        t3 = add(t3, t3)
        var z3 = multiply(x, z)
        z3 = add(z3, z3)
        var y3 = multiply(b, t2)
        y3 = subtract(y3, z3)
        var x3 = add(y3, y3)
        y3 = add(x3, y3)
        x3 = subtract(t1, y3)
        y3 = add(t1, y3)
        y3 = multiply(x3, y3)
        x3 = multiply(x3, t3)
        t3 = add(t2, t2)
        t2 = add(t2, t3)
        z3 = multiply(b, z3)
        z3 = subtract(z3, t2)
        z3 = subtract(z3, t0)
        t3 = add(z3, z3)
        z3 = add(z3, t3)
        t3 = add(t0, t0)
        t0 = add(t3, t0)
        t0 = subtract(t0, t2)
        t0 = multiply(t0, z3)
        y3 = add(y3, t0)
        t0 = multiply(y, z)
        t0 = add(t0, t0)
        z3 = multiply(t0, z3)
        x3 = subtract(x3, z3)
        z3 = multiply(t0, t1)
        z3 = add(z3, z3)
        z3 = add(z3, z3)
        return (x3, y3, z3)
    }

    func sum(
        _ first: (x: Element, y: Element, z: Element),
        _ second: (x: Element, y: Element, z: Element),
        b: Element
    ) -> (x: Element, y: Element, z: Element) {
        let (x, y, z) = first
        var t0 = multiply(x, second.x)
        var t1 = multiply(y, second.y)
        var t2 = multiply(z, second.z)
        var t3 = add(x, y)
        var t4 = add(second.x, second.y)
        t3 = multiply(t3, t4)
        t4 = add(t0, t1)
        t3 = subtract(t3, t4)
        t4 = add(y, z)
        var x3 = add(second.y, second.z)
        t4 = multiply(t4, x3)
        x3 = add(t1, t2)
        t4 = subtract(t4, x3)
        x3 = add(x, z)
        var y3 = add(second.x, second.z)
        x3 = multiply(x3, y3)
        y3 = add(t0, t2)
        y3 = subtract(x3, y3)
        var z3 = multiply(b, t2)
        x3 = subtract(y3, z3)
        z3 = add(x3, x3)
        x3 = add(x3, z3)
        z3 = subtract(t1, x3)
        x3 = add(t1, x3)
        y3 = multiply(b, y3)
        t1 = add(t2, t2)
        t2 = add(t1, t2)
        y3 = subtract(y3, t2)
        y3 = subtract(y3, t0)
        t1 = add(y3, y3)
        y3 = add(t1, y3)
        t1 = add(t0, t0)
        t0 = add(t1, t0)
        t0 = subtract(t0, t2)
        t1 = multiply(t4, y3)
        t2 = multiply(t0, y3)
        y3 = multiply(x3, z3)
        y3 = add(y3, t2)
        x3 = multiply(t3, x3)
        x3 = subtract(x3, t1)
        z3 = multiply(t4, z3)
        t1 = multiply(t3, t0)
        z3 = add(z3, t1)
        return (x3, y3, z3)
    }
}
