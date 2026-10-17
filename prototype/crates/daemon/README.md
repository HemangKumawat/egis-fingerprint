# Daemon and client ABI

The daemon owns the USB actor, trust policy and root-private metadata behind
`net.reactivated.Fprint`. Standard Device methods/signals support the fprintd
contract; `egisctl` uses that same authority. Kernel bus credentials, exact account
identity, an exclusive claim, operation generation and settled cancellation bind
requests. Native sudo/lock origin classification and watchers fail closed; native
`polkit-1` verification is refused because its original action cannot be bound.
Legacy scoped root-CLI origin checks remain supported.

Verification status is accepted only from the pinned root-owned service and the
current operation. Authorization is rechecked before releasing a successful match
and before committing enrollment metadata. If authorization is lost after chip
commit, that ID remains foreign; it is not automatically deleted or adopted.

Optional `TestVerifyStart()` starts one own-account `any` attempt with the same
native unlocked-session proof as GUI enrollment; it does not write templates or
metadata. `VerifyStop` cancels it. `GetLastVerifyFinger() -> s` returns only the
canonical finger label of a current authorized match to its own claimant; it
returns no chip ID, template or reusable token. Stop, release, disconnect and a
new operation invalidate it. These extensions do not relax standard VerifyStart
or PAM origin checks.

See [offline checks](../../README.md), [policy](../../../policy/README.md) and the
[root README](../../../README.md) for the complete defaults and limits.
