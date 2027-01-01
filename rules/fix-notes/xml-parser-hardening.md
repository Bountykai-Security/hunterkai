# Do not enable entity resolution in XML parsers

**Applies to:** XML parser configuration rules (`py.xxe-parser-config`, `js.xxe-parser-config`).
CWE-611.

## Why

XML documents can declare entities that refer to files or URLs
(`<!ENTITY x SYSTEM "file:///etc/passwd">`). A parser that is told to resolve entities, to load
external DTDs or to use the network will read those files into the document or make the server
send requests on the document author's behalf (XML external entity injection, XXE). These
options are off by default in current parser versions; this code turns them on explicitly.

## Fix

Remove the option, or set it to the safe value explicitly.

```python
from lxml import etree
parser = etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)

# For untrusted input, prefer defusedxml, which refuses entities and DTDs:
from defusedxml.ElementTree import fromstring
```

```js
const doc = libxmljs.parseXml(xml, { noent: false, nonet: true });
```

If the application does not need DTDs at all, reject documents that contain a `<!DOCTYPE`
before parsing them.

## When the finding does not apply

Entity resolution is safe only for documents that the application itself produced and that no
user can influence, such as files bundled with the code. Even then, prefer the safe settings:
inputs tend to change source over time.
