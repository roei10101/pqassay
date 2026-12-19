`--suggest-fixes` with an `upstream:` section crashed with `KeyError:
'upstream'` while building the fixed application, so a proxy whose
upstream settings broke the migration never got a verified fix.
