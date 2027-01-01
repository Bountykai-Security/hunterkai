from lxml import etree

_PARSER = etree.XMLParser(resolve_entities=True, no_network=False)


def parse_catalog(raw):
    root = etree.fromstring(raw, _PARSER)
    return [{"sku": p.get("sku"), "name": p.findtext("name")} for p in root.iter("product")]
