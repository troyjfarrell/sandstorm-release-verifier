Sandstorm Release Verifier
==========================

Sandstorm releases, from version 0.309, are verified with GNU Privacy Guard,
which lives at bin/gpg in the Sandstorm bundle.  Unfortunately, on many
servers, errors loading shared libraries prevent this from working in versions
0.309-0.312.  This program replaces the bin/gpg program with a
statically-linked equivalent.

Build
-----

The ``x86_64-unknown-linux-musl`` target makes the resulting binary
statically-linked:

```
cargo build --release --target x86_64-unknown-linux-musl
```

Deploy
------

Copy ``target/x86_64-unknown-linux-musl/release/sandstorm-release-verifier`` to
``$SANDSTORM_ROOT/latest/bin/gpg``.  On most systems, this is
``/opt/sandstorm/latest/bin/gpg``.  After this, you can either update manually
by running ``$SANDSTORM_ROOT/sandstorm update`` or wait for the updater to try
again.
