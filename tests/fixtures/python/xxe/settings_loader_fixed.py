from lxml import etree

SETTINGS_FILE = "/etc/inventory/settings.xml"


def load_settings(path=SETTINGS_FILE):
    parser = etree.XMLParser(resolve_entities=False)
    tree = etree.parse(path, parser)
    return {node.tag: node.text for node in tree.getroot()}
