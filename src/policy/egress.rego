package ew_egress
import rego.v1

default allow := false
allow if {
    input.action == "PUBLIC_QUERY"
    q := input.query
    q.mode == "PUBLIC"
    q.offline == false
    q.destination in {"pypi.org","registry.npmjs.org","api.github.com","loopback"}
    q.destination == q.approved.destination
    q.tokens == q.approved.tokens
    q.path == q.approved.path
    q.purpose == q.approved.purpose
    q.reviewed == true
    q.redirects == false
    count(q.tokens) > 0
    every word in q.tokens {
        regex.match("^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$",word)
    }
}
