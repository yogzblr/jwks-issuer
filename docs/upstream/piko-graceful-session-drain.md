# Draft upstream issue for andydunstall/piko (not filed)

Status: draft written 2026-12-16 from the measurements in `docs/NOTES.md` (K-5). Pinned commit `5582231`. Review the wording and re-check the code references on the current Piko `main` before filing. Nothing here is a change to Piko; this repository never modifies it.

---

**Title:** Proxy returns 502 "upstream unreachable" for requests routed to an upstream session that is closing or has said GoAway; request is not retried on another session

**Summary**

When an upstream agent replaces its session (for example to renew a short-lived JWT, keeping the endpoint registered the whole time), requests can fail with `502 {"error":"upstream unreachable"}` even though a healthy second session for the same endpoint is already registered. In our measurements the failed requests never reached the upstream application, so retrying them on another session would be safe.

**Setup**

- Piko `5582231`, one server, JWT auth on the upstream port (tokens of a few minutes, exp enforced by the server).
- Agent built on the Piko Go SDK (`client.Listener`). To renew a token without a gap the agent opens a second listener (new token), waits until it is registered, then removes the first one.
- Two sessions for the same endpoint; the proxy balances across them.

**What we see**

1. **Agent calls `Listener.Close()` (GoAway) on the old session.** The server only notices the session is gone the next time it dials it (`upstream.ErrGone`), removes it then, and the request that triggered the dial fails with 502. Exactly one request is lost per handoff (7 failures in 300 requests over 7 renewals in our first measurement).
2. **Agent calls `Listener.Shutdown()` (closes the connection) on an idle old session.** The server keeps the session in its registry for about 1 to 2 ms until it notices the close; a request routed to it in that window fails with 502. Requests that the proxy had already routed and that were still on the way to the agent when the connection closed fail the same way. Under load (8 concurrent clients, flat out, 2 CPUs, `-race`) about 3.6 failures per renewal with an immediate close; 0.7 to 1.2 after we time the close to follow Piko's round robin (about 0.8 % of requests). Of 1179 failures in the baseline, all were 502, 1174 never reached the application, and 1166 happened within about 40 ms after the close. Server log: `proxy request ... EOF`.
3. **Letting the server end the old session at token `exp`** (server closes it and removes it from its registry) avoids the window, but cuts requests that are in flight on that session (failures with `reached_backend=true`), so it is not a fix either.

There is no way for an agent to take a session out of rotation without either a lost request or cut in-flight requests.

**Expected**

Any of these would remove the loss (in order of preference):

1. **Graceful drain on GoAway:** when a session sends GoAway, the server immediately stops selecting that session for new requests, lets in-flight requests finish, then closes it. (Today the GoAway is only discovered at the next dial.)
2. **Retry on a different session when the dial or stream open fails** before any bytes of the request were delivered. The request has not reached the upstream, so a retry is safe even for non-idempotent methods. Only if another session for the endpoint exists.
3. **Remove the session from the registry as soon as the connection closes**, before the next selection (shrinks the 1 to 2 ms window; does not remove the in-flight class).

**Why it matters**

Short-lived JWT upstream auth (the documented multi-tenant pattern) needs a session handoff at every renewal. At production-like settings (10 minute tokens, renewal at about 60 %, 100 requests per second) we estimate about 0.1 lost request per handoff. It is small but not zero, and callers cannot tell it from a real outage.

**Reproduction**

A Go test using the Piko SDK and a real server: two listeners for one endpoint, a loop of concurrent GETs through the proxy, close the first listener (`Close()` for case 1, `Shutdown()` for case 2) while requests flow, count 502s. We can attach the harness (`agent/internal/tunnel/stress_test.go` in https://github.com/yogzblr/jwks-issuer, build tag `stress`).

**Offer**

Happy to send a PR for option 1 or 2 if you think either fits the design.
