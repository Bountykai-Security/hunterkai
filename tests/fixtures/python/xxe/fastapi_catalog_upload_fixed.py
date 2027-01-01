import defusedxml.ElementTree as SafeET
from fastapi import FastAPI, UploadFile

app = FastAPI()


@app.post("/catalog/upload")
async def upload_catalog(file: UploadFile):
    content = await file.read()
    tree = SafeET.fromstring(content)
    return {"products": len(tree.findall("product"))}
