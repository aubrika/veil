# Lexicons

The seven Veil record types, as atproto lexicons: `key`, `head`, `grant`,
`delivery`, `sealed`, `keyring` and `link`.

They are written for the placeholder namespace, `dev.example`, which is what
`Namespace::placeholder()` gives and what the tests and test vectors use. A
deployment under another namespace changes the prefix of each file's `id`
(`dev.example.key` becomes `com.yourdomain.veil.key`) and nothing else: the
record shapes do not depend on the namespace.

The byte lengths given for keys and signatures are suite 1's. `docs/FORMATS.md`
has the encodings the lexicons cannot express: the canonical bytes that are
hashed and signed, and what is inside each sealed part.
