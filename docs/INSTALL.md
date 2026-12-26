# Installation

1. Install Python 3.10+ (64-bit) and unzip the project.
2. In the project folder:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux:   source .venv/bin/activate
pip install -r requirements.txt
streamlit run app.py
```

Always start the app from the project folder, so `.streamlit/config.toml` (localhost only, dark
theme) is applied.

Dependencies are downloaded from PyPI and are not bundled. For an offline machine, run
`pip download -r requirements.txt -d wheels` on a similar online machine, then
`pip install --no-index --find-links wheels -r requirements.txt`.

## Optional
- Run tests: `pip install -r requirements-dev.txt && python -m pytest`
- Rebuild data and models: `python -m ai_engine.dataset && python -m ai_engine.train`
- Store the database elsewhere: set `WIFIX_DATA_DIR` to an existing folder.

If the shipped model does not match your scikit-learn version, it is retrained automatically on
first use (under a minute on a typical laptop).
