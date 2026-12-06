# backend/data/ - test users

| File | Committed | Read by | What it is |
|---|---|---|---|
| `users.json` | yes | `app/auth.py` (`dev_users`, `mint_dev_token`) | Test users for `AUTH_MODE=dev` (only with `ENV=local`). `frank` and `hemant` have the `Admin` role (may run detection and approve); `erin` is read-only. The sign-in page lists them via `GET /auth/dev-users`. |
| `group_map.json` | optional, not present | `app/auth.py` (`_group_map`) | With `AUTH_MODE=entra`: maps Entra group object ids (GUIDs) to names, e.g. `{"0b1c...": "SecOps"}`. |

Format of `users.json` (one entry per user; the key is the user id put in the token's `sub`):

```json
{"frank": {"tenant": "contoso", "groups": ["secops"], "roles": ["Admin"], "title": "SOC lead - can approve containment"}}
```
