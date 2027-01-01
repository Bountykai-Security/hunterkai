# Decode untrusted data with a data-only format

Applies to: insecure deserialization (CWE-502).

## What is wrong

Data from outside the program is decoded with a format that can create arbitrary objects:
Python's `pickle`, `marshal` and `shelve`, PyYAML's unsafe loaders, `jsonpickle`, `dill`, model
files loaded through pickle (PyTorch, joblib), or JavaScript libraries that revive functions
(`node-serialize`, unsafe YAML types). Decoding such data runs code chosen by whoever wrote it.

## How to fix

- Use a format that can only hold data: JSON, or YAML with the safe loader. Validate the result
  against a schema before using it.
- Load model and object files only from trusted, integrity-checked locations, never from an
  upload or a request. Prefer weights-only formats (`weights_only=True`, safetensors).
- If serialized objects must cross a trust boundary, sign them (HMAC) and verify the signature
  before decoding; prefer redesigning the exchange around plain data.

## Python

```python
import json

import torch
import yaml

settings = yaml.safe_load(document)  # never yaml.load with Loader=yaml.Loader
payload = json.loads(body)
state = torch.load(checkpoint_path, weights_only=True)
```

## JavaScript

```js
const payload = JSON.parse(body); // plain data only
const settings = settingsSchema.parse(payload); // validate the shape, for example with zod

// js-yaml 4: load() uses the safe default schema; never add function types for input
const config = yaml.load(document);
```
