## HunterKai report

**Summary:** 2 misuse findings, 1 candidate, not yet judged. Not listed: 1 Plausible, 1 Assist pointer. --show all lists every finding. Precision: unmeasured.

Repository `demo-repo` · scan `20261111T100000Z-0a1b2c3d` · engine `0.1.0` · spec pack `0123456789ab` · configuration `interactive` · mode offline · wall time 12.3 s

### Misuse present (2)

A risky call or setting. HunterKai does not claim that it can be exploited.

#### HK-0003 · Hard-coded secret: a credential is written in the source

- **Where:** `config/keys.py:7`
- **Severity:** high · **Rule:** `test.hardcoded-secret` · **CWE:** CWE-798
- **Tier:** misuse present (a local engine rule matched; this is not a claim of exploitability)
- **Details:** Engine-written explanation.
- **Masked value:** `hunt…(45 chars, #62b760d4)`
- **Fix:** hardcoded-secret

#### HK-0001 · Debug mode enabled in production code

- **Where:** `src/app/settings.py:3` in `app.settings`
- **Severity:** medium · **Rule:** `test.misconfiguration` · **CWE:** CWE-16
- **Tier:** misuse present (a local engine rule matched; this is not a claim of exploitability)
- **Details:** The application starts with debug mode on.
- **Fix:** misconfiguration

````python
DEBUG = True  # ```fence```
print('```')
````

### Candidates, not yet judged (1)

A path from outside data to a dangerous call: a place to check, not a proved bug.

HunterKai applies the sanitizers it knows. It does not yet evaluate most checks in your code, so a candidate may already be protected.

#### HK-0002 · SQL injection: request data reaches a query

- **Where:** `packages/@org/team/src/db.js:20` in `runQuery`
- **Severity:** critical · **Rule:** `test.sql-injection` · **CWE:** CWE-89
- **Tier:** candidate, not yet judged (an engine-only flow that no model has judged)
- **Fix:** sql-injection

<details>
<summary>Evidence chain: 3 steps, source first</summary>

**1. Source** at `src/\x1b[31mred\x1b[0m\x1b]8;;https://example.invalid\x07link\x1b]8;;\x07.js:4` in `handler`: the data enters here

```javascript
const q = req.query.q; // \u{202e} \u{2066}admin\u{2069} \u{2066}
```

**2. String building** at `packages/@org/team/src/util.js:10` in `build\u{200b}Query`: string building

```javascript
return '`' + q + '`';
```

**3. Sink** at `packages/@org/team/src/db.js:20` in `runQuery`: reaches the dangerous call

```javascript
xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx… [10484560 more characters]
```

</details>

---

**Coverage:** analysed 6 of 131 files (1 partially); 1 crashed; 1 capped by a work bound; 122 skipped: top rules vendored or installed dependency (120), binary (1), minified (1); 1 present but not analysed.

**Coverage by class**

| Class | State | What is modelled |
| --- | --- | --- |
| SQL injection | enabled | Sinks modelled for the test pack \| two wrappers unmodelled. |
| Cross-site scripting (reflected) | held | Precision for this class is not measured yet. |

<sub>Precision: unmeasured. HunterKai does not find every bug, and an empty report does not mean the code is secure.</sub>
