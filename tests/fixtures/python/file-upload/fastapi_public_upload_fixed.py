import os
import shutil
import uuid

from fastapi import FastAPI, UploadFile

app = FastAPI()
PUBLIC_UPLOADS = "/srv/app/public/uploads"


@app.post("/uploads")
async def upload(file: UploadFile):
    name = uuid.uuid4().hex + (".png" if file.content_type == "image/png" else ".bin")
    with open(os.path.join(PUBLIC_UPLOADS, name), "wb") as target:
        shutil.copyfileobj(file.file, target)
    return {"url": f"/uploads/{name}"}
