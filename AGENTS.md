strict no backward compatibility or leftover legacy code path.
run cargo clippy to lint after rust code changes; a `cargo fmt` reformat alone skips it.
rust is kept as `cargo fmt` formats it under `rustfmt.toml`, and CI checks it.
no change logs