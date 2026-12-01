# Passkey test site

A pretend website for trying passkeys: create one, sign in with it, and see
every check a real website would make, passing or failing. For testing Secret
Vault's passkeys (`docs/passkeys.md`) and for comparing them with the
passkeys your browser or phone make themselves.

It needs [Node.js](https://nodejs.org) 24 or newer and nothing else.

```sh
node tools/passkey-test-site/server.mjs
```

Open <http://localhost:8765>. Browsers allow passkeys on `localhost` without
HTTPS. Use made-up usernames; accounts are kept in memory and vanish when you
stop the server.

| Option | |
| --- | --- |
| `--port N` | Listen on another port (default 8765) |
| `--origin URL` | The address the browser shows, when something in front of the server provides HTTPS, such as a private network's proxy |

The server listens on this computer only. It is a test tool with no sign-in
protection of its own: never put it on the public internet.

## Phones

A phone needs an HTTPS address with a real name, so `localhost` on the
computer is not enough. Put an HTTPS proxy that only your own devices can
reach in front of the server and pass that address with `--origin`.

## Tests

```sh
node --test tools/passkey-test-site/test/*.test.mjs
```

To check another program's passkeys against this website's checks, write one
registration and sign-in to a JSON file (the shape is `sample()` in
`test/site.test.mjs`) and name it in `PASSKEY_FIXTURE`. Saved samples are not
kept in the repository.
