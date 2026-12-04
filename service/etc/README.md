# kldap-ldap-sync-service configuration

`config.json` is the whole configuration. Paths in it are resolved against the
process's working directory, not this file, so run the service from the
directory that contains `etc/` (or use absolute paths from a unit file).

```sh
# From the repository's service/ directory, with the packaged distribution:
./build/install/kldap-ldap-sync-service/bin/kldap-ldap-sync-service \
  --config etc/config.json
```

Before restarting, check that a config parses and see what the service
understood (secrets are elided):

```sh
./build/install/kldap-ldap-sync-service/bin/kldap-ldap-sync-service \
  --check-config --config etc/config.json
```

`--generate-config <path>` writes a complete default file to diff a
deployment against.

## Admin password

`directory.admins[].password` may be written in plaintext; the service hashes
it before it reaches the database. To keep the plaintext out of the config
file entirely, store a hash instead:

```sh
./build/install/kldap-ldap-sync-service/bin/kldap-ldap-sync-service \
  --hash-password 'the real secret'
# {PBKDF2-SHA256}120000$...$...
```

Paste that value into `password`. The admin entry is created only on first
start; a later restart does not overwrite a password changed through LDAP.

## TLS material

`tls.certificate` and `tls.privateKey` are DER, not PEM. A self-signed pair
for testing:

```sh
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem \
  -days 3650 -nodes -subj "/CN=localhost"
openssl x509  -in cert.pem -outform der -out cert.der
openssl pkcs8 -topk8 -nocrypt -in key.pem -outform der -out key.der
```

Then set, for example:

```json
"tls": { "certificate": "etc/cert.der", "privateKey": "etc/key.der" },
"ldapsPort": 6360
```

With `tls` present, plaintext LDAP also offers StartTLS. A non-zero
`ldapsPort` adds a listener that is TLS from the first byte. If `tls` is
configured but either file is missing or unreadable, the service refuses to
start rather than serving without encryption.

## Kanidm `ldap-sync`

The admin DN and password in `directory.admins` are exactly the credentials
Kanidm's `ldap-sync` binds with. In Kanidm's `ldap-sync` configuration, use
the same bind DN (`cn=sync,dc=example,dc=org` in the sample) and the secret
behind its password/hash. Because this account is in `directory.admins`, it
may read the naming context; `userPassword` is still never returned to it,
and further sensitive types can be added to `access.hiddenAttributes`.
