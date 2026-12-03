# SMAIL
This is an implementation of a simple messaging system, in which hosts can communicate safely and reliably over the internet via a transparent relay. The identity clients use protocol-wise is an openpgp primary key fingerprint, which is neat since this fascilitates users to address each other via email addresses.

The state of the project is to currently achieve 1-to-1 communication reliably. TLS connections between clients and the relay are maintained and L5 SMAIL acknowledgements are sent on a client-to-client basis. Per-hop reliability relies on TCP functionality.
For now, two message types are supported:
- REGISTER: Client registers at the relay.
- SEND: Message to be sent to a given recipient. Public openpgp key material must be  accessible via keys.openpgp.org or provisioned manually in the client. SEND/ack is sent back to the sender to notify of delivery.

## Identity

smail does not generate or publish keys: you create and manage them yourself with GnuPG.
Generate a key pair and accept the defaults, which give an Ed25519 signing key and a
Curve25519 (cv25519) encryption subkey, as smail requires:

```sh
gpg --generate-key
```

Then place the keys where smail reads them, using the fingerprint `gpg --generate-key` printed:

```sh
FP=<your fingerprint>
H=~/.smail                                  # or your SMAIL_HOME
mkdir -m 700 -p "$H"
gpg --export "$FP"             > "$H/pubring.gpg"
gpg --export-secret-keys "$FP" > "$H/secring.gpg"
chmod 600 "$H/secring.gpg"
echo "$FP"                     > "$H/identity"
```

To let others find you with `smail lookup <email>`, publish your public key on
keys.openpgp.org, using your own key ID:

```sh
gpg --keyserver hkps://keys.openpgp.org --send-keys <KEY-ID>
```

keys.openpgp.org only makes the key public by e-mail after you verify the address; request
the verification e-mail at https://keys.openpgp.org/manage.

## Quick local example

With identities for snail1 in `/tmp/snail1` and snail2 in `/tmp/snail2` (as above). If their keys are
on keys.openpgp.org, smail fetches them by fingerprint by itself. Otherwise, put each other's
public key in `contacts/`, named by the full fingerprint (40 hex digits, upper case):

```sh
./build/smail-relay 7465 cert.pem key.pem &
mkdir -p /tmp/snail1/contacts /tmp/snail2/contacts
gpg --export <SNAIL2_FP>   > /tmp/snail1/contacts/<SNAIL2_FP>     # on snail2's machine; hand the file to snail1
gpg --export <SNAIL1_FP> > /tmp/snail2/contacts/<SNAIL1_FP>     # on snail1's machine; hand it to snail2
SMAIL_HOME=/tmp/snail1 ./build/smail send <SNAIL2_FP> "hi snail2"
SMAIL_HOME=/tmp/snail1 ./build/smail run localhost 7465 cert.pem &
SMAIL_HOME=/tmp/snail2   ./build/smail run localhost 7465 cert.pem
```

## Terminal UI

```sh
SMAIL_HOME=/tmp/snail1 ./build/smail ui localhost 7465 cert.pem
```

Menu: `1) run` starts/stops the connection to the relay in the background (output in
`$SMAIL_HOME/run.log`), `2) send` sends to an e-mail address, `3) mailbox` shows one
conversation per e-mail address, with received SENDs on the left and sent ones on the right.
