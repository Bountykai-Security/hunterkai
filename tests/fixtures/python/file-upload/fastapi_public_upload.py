import os
import shutil

from fastapi import FastAPI, UploadFile

app = FastAPI()
PUBLIC_UPLOADS = "/srv/app/public/uploads"


@app.post("/uploads")
async def upload(file: UploadFile):
    name = os.path.basename(file.filename or "upload.bin")
    with open(os.path.join(PUBLIC_UPLOADS, name), "wb") as target:
        shutil.copyfileobj(file.file, target)
    return {"url": f"/uploads/{name}"}
