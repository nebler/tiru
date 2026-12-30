# Third-party material

tiru itself is MIT licensed (see `LICENSE`). These files in the repository come from other projects and keep
their own licences:

| Path | From | Licence |
|---|---|---|
| `tests/jq/upstream/` | [jq](https://github.com/jqlang/jq) test suite | `tests/jq/upstream/COPYING` |
| `tests/quickjs/bellard/` | [QuickJS](https://bellard.org/quickjs/) tests | MIT, `tests/quickjs/bellard/LICENSE` |
| `tests/quickjs/ng/` | [QuickJS-NG](https://github.com/quickjs-ng/quickjs) tests | MIT, `tests/quickjs/ng/LICENSE` |

`tests/jq/data/` has a small sample of public GitHub events from GH Archive, with email addresses already hashed there.

The guest programs (Lua, SQLite, jq, QuickJS, Alpine packages) are not in the repository. `programs/fetch.ts` and
`programs/alpine.ts` download them from their own projects. A built copy of the showcase site contains translated
versions of them, so anyone who publishes that site has to include their licences too.
