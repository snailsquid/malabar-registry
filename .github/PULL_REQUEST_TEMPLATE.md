## Plugin submission / update

- **Plugin ID:**
- **Version:**
- **Repository URL (`https://`):**
- **Pinned 40-char commit SHA:**
- **Subdir (if any):**

### Permissions requested in `plugin.json`
- [ ] `requires.http` domains (note if `"*"` wildcard is requested):
- [ ] `requires.hooks` (passive hooks like `on_message`):
- [ ] `requires.store` / `requires.scheduler`:
- [ ] Secret config fields (`secret: true`):

### Checklist
- [ ] `python3 scripts/validate.py --fetch index.json` passes locally
- [ ] `manifest.id` and `manifest.version` match `index.json`
- [ ] `verified` is `false` (maintainers set `true` after review)
