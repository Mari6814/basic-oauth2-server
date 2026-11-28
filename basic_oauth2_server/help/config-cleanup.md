# config cleanup

Delete the files this server created: the SQLite database (plus WAL/SHM), the
config file, the generated app key and the server pid/info files. Empty app
directories are removed afterwards.

```
basic-oauth2-server config cleanup [--yes]
```

Without `--yes` it lists every file and asks for confirmation (default: no).
With `--yes` it deletes everything without asking.

```bash
basic-oauth2-server config cleanup
basic-oauth2-server config cleanup --yes
```

If you use a custom `--db`, that database is included in the list. Files that
belong to other applications are never deleted.
