# Parse untrusted XML without entities

Applies to: XML external entities (CWE-611).

## What is wrong

An XML parser processes the document type definition (DTD) of untrusted XML. An entity such as
`<!ENTITY secret SYSTEM "file:///etc/passwd">` makes the parser read a local file into the
document, or fetch a URL from the server (server-side request forgery). Nested entity
definitions can also expand to gigabytes and exhaust memory.

## How to fix

- Parse untrusted XML with a parser that refuses DTDs and entities, such as Python's
  `defusedxml`.
- Otherwise configure the parser explicitly: no external entity resolution, no DTD loading and
  no network access. Do not rely on library defaults, which differ between versions (lxml only
  stopped resolving external entities by default in release 5.0).
- Prefer JSON when you control the format.

## Python

```python
from defusedxml.ElementTree import fromstring
from lxml import etree

root = fromstring(xml_text)

# lxml with an explicit, safe parser
parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)
root = etree.fromstring(xml_bytes, parser=parser)
```

## JavaScript

```js
// libxmljs: keep entity substitution off and network access disabled
const doc = libxmljs.parseXml(xml, { noent: false, nonet: true });

// fast-xml-parser never fetches external entities; also skip entity processing
const { XMLParser } = require("fast-xml-parser");
const data = new XMLParser({ processEntities: false }).parse(xml);
```
