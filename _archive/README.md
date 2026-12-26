# Archive

Empty for now. Code that is retired from this repository comes here instead of being deleted, so nothing is ever lost.

The rules:

1. Move the file here whole, under its old path: `core/x.py` becomes `_archive/core/x.py`.
2. Add a line to the table below: the path, the date, why it was retired, and what replaced it.
3. Nothing in `core/`, `ops/`, `bin/` or `tests/` may use a file from here. [`tests/test_boundary.py`](../tests/test_boundary.py) fails if one does.
4. To use something again, move it back and test it. Never import it from here.

| Path | Retired | Why | Replaced by |
|---|---|---|---|
