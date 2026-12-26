package ew_managed

import rego.v1

# Additional restrictions only. The controller checks the single live domain,
# attests the complete observations and orders exact UTC fractions before use.
default decisions := false

decisions := [decision(c) | some c in input.cases] if {
    is_array(input.cases)
    is_array(input.rules)
    is_array(input.held)
    is_object(input.domain)
    every r in input.rules {
        r.effect in {"DENY", "HOLD"}
        r.domain == input.domain
        is_array(r.impact)
        is_array(r.when.all)
    }
}

covered(required, actual) if {
    every label in required { label in actual }
}

exempt(r, c) if {
    covered(r.except.all, c.tags)
    [r.id, r.except.proof] in c.proofs
}

matches(r, c) if {
    some item in c.impacts
    item in r.impact
    covered(r.when.all, c.tags)
    object.get(r.when, "from", "") <= c.at
    c.at < object.get(r.when, "before", "~")
    not exempt(r, c)
}

decision(c) := {"deny": deny, "hold": hold, "pending": pending} if {
    is_string(c.at)
    is_array(c.impacts)
    is_array(c.tags)
    is_array(c.proofs)
    deny := [r.id | some r in input.rules; r.effect == "DENY"; matches(r, c)]
    hold := [r.id | some r in input.rules; r.effect == "HOLD"; matches(r, c)]
    pending := [item | some item in c.impacts; item in input.held]
}
