# users create

Create a user.

```
basic-oauth2-server users create --username alice [--password PASSWORD]
```

Without `--password` the password is read from stdin, or prompted when stdin
is a terminal:

```bash
printf 'secret\n' | basic-oauth2-server users create --username alice
basic-oauth2-server users create --username alice --password secret
```
