# config

Inspect or create the XDG configuration.

```
basic-oauth2-server config <paths|show|init|cleanup>
```

- `config paths` - print config/data/state directories, database and key file
- `config show` - print `config.toml` and the effective database path
- `config init` - write a commented default `config.toml`
- `config cleanup` - delete the database, config, app key and server state files

Configuration precedence: CLI flag > config file > environment variable >
default.

Files live under the XDG config, data and state directories; `config paths`
prints every location.
