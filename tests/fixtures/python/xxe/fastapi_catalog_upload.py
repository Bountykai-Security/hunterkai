from fastapi import FastAPI, UploadFile
from lxml import etree

app = FastAPI()


@app.post("/catalog/upload")
async def upload_catalog(file: UploadFile):
    content = await file.read()
    parser = etree.XMLParser(resolve_entities=True, load_dtd=True)
    tree = etree.fromstring(content, parser=parser)
    return {"products": len(tree.findall("product"))}
