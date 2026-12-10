# Extended arithmetic semantics

Extended add/subtract (register and immediate) and `sdiv` retain their exact
decodes but explicitly emit unimplemented p-code. The inherited ordinary
add/subtract and unsigned division bodies did not establish the missing carry,
borrow, or signed/saturating division behavior. The original `udiv` and
ordinary arithmetic bodies remain in place. Packaged tests distinguish the
unsupported forms from ordinary arithmetic. Resolving their numeric semantics
requires independent architectural evidence rather than mnemonic-based guesses.
